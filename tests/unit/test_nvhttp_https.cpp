/**
 * @file tests/unit/test_nvhttp_https.cpp
 * @brief Exercise the GameStream HTTPS server, its application asset endpoint and launch client identity.
 */

// test includes
#include "../tests_common.h"

// standard includes
#include <array>
#include <chrono>
#include <filesystem>
#include <format>
#include <fstream>
#include <functional>
#include <future>
#include <memory>
#include <string>
#include <string_view>
#include <thread>
#include <utility>
#include <vector>

// lib includes
#include <boost/asio/ssl.hpp>
#include <Simple-Web-Server/client_https.hpp>

#ifdef _WIN32
  // lib includes
  #include <Windows.h>
#endif

// local includes
#include <src/config.h>
#include <src/crypto.h>
#include <src/nvhttp.h>
#include <src/process.h>
#include <src/rtsp.h>
#include <src/stream.h>
#include <src/utility.h>
#include <src/uuid.h>

#ifdef __linux__
  // local includes
  #include <src/usb_stream_tunnel.h>
#endif

namespace {
  using namespace std::chrono_literals;
  using boost::asio::ip::tcp;
  namespace fs = std::filesystem;

  /**
   * @brief Run real HTTPS callbacks against an isolated loopback listener.
   */
  struct NvhttpHttpsTest: BaseTest {
    /**
     * @brief Create credentials and start the production HTTPS accept handler.
     */
    void SetUp() override {
      BaseTest::SetUp();
      const auto credentials = crypto::gen_creds("Sunshine HTTPS test", 2048);
      const auto prefix = "https-" + uuid_util::uuid_t::generate().string();
      certificate_file = fs::path {SUNSHINE_TEST_BIN_DIR} / (prefix + "-cert.pem");
      private_key_file = fs::path {SUNSHINE_TEST_BIN_DIR} / (prefix + "-key.pem");
      std::ofstream {certificate_file} << credentials.x509;
      std::ofstream {private_key_file} << credentials.pkey;

      server = nvhttp::test_support::make_https_server(certificate_file.string(), private_key_file.string(), handler_scope, launch_requests);
      server->io_service = std::make_shared<boost::asio::io_context>();
      server->config.address = "127.0.0.1";
      server->config.port = 0;
      server->start([this](unsigned short assigned_port) {
        port = assigned_port;
      });
      server->io_service->poll();
      ASSERT_NE(port, 0);
    }

    /**
     * @brief Drain canceled callbacks and remove the generated credentials.
     */
    void TearDown() override {
      if (server) {
        server->stop();
        server->io_service->restart();
        server->io_service->poll();
        server.reset();
      }
      std::error_code cleanup_error;
      std::filesystem::remove(certificate_file, cleanup_error);
      std::filesystem::remove(private_key_file, cleanup_error);
      BaseTest::TearDown();
    }

    std::unique_ptr<SimpleWeb::ServerBase<nvhttp::SunshineHTTPS>> server;  ///< Server running production accept and handshake callbacks.
    std::shared_ptr<SimpleWeb::ScopeRunner> handler_scope;  ///< Guard used by the server destructor.
    unsigned short port = 0;  ///< Assigned loopback port.
    std::filesystem::path certificate_file;  ///< Generated server certificate.
    std::filesystem::path private_key_file;  ///< Generated server private key.
    bool launch_requests = false;  ///< Enable the paired-client launch test routes.
  };

  /**
   * @brief Exercise launch requests from independent TLS clients with synthetic pairing state.
   */
  struct LaunchIdentityTest: NvhttpHttpsTest {
    using Client = SimpleWeb::Client<SimpleWeb::HTTPS>;  ///< HTTPS client supporting a persistent test connection.

    /**
     * @brief Start the HTTPS server and isolate its pairing state from the user's state.
     */
    void SetUp() override {
      launch_requests = true;
      ASSERT_NO_FATAL_FAILURE(NvhttpHttpsTest::SetUp());
      const auto scratch_dir = fs::path {SUNSHINE_TEST_BIN_DIR} / ("launch-identity-" + uuid_util::uuid_t::generate().string());
      ASSERT_TRUE(fs::create_directory(scratch_dir));
      scratch = scratch_dir;
      original_state_file = std::exchange(config::nvhttp.file_state, (scratch / "state.json").string());
#ifdef __linux__
      original_usb = std::exchange(config::nvhttp.usb_wired_streaming_enabled, true);
#endif
      nvhttp::test_support::reset_client_state();
      server_thread = std::jthread([this]() {
        server->io_service->run();
      });
    }

    /**
     * @brief Stop the server and restore the test process's pairing configuration.
     */
    void TearDown() override {
      if (server_thread.joinable()) {
        server->io_service->stop();
        server_thread.join();
      }
      // A launch that replaced a test's pending launch would otherwise stay pending for the next test.
      if (const auto pending = rtsp_stream::test_support::pending_launch()) {
        rtsp_stream::launch_session_clear(pending->id);
      }
      NvhttpHttpsTest::TearDown();
      if (!scratch.empty()) {
        nvhttp::test_support::reset_client_state();
        config::nvhttp.file_state = original_state_file;
#ifdef __linux__
        config::nvhttp.usb_wired_streaming_enabled = original_usb;
#endif
        std::error_code ec;
        fs::remove_all(scratch, ec);
        EXPECT_FALSE(ec) << ec.message();
      }
    }

    /**
     * @brief Construct a client that presents the supplied generated certificate.
     *
     * @param name Base name for the generated certificate and key files.
     * @param credentials Generated TLS certificate and private key.
     * @return HTTPS client for the test listener.
     */
    std::unique_ptr<Client> make_client(const std::string &name, const crypto::creds_t &credentials) {
      const auto cert = scratch / (name + ".crt");
      const auto key = scratch / (name + ".key");
      EXPECT_TRUE((std::ofstream {cert} << credentials.x509));
      EXPECT_TRUE((std::ofstream {key} << credentials.pkey));
      auto client = std::make_unique<Client>(std::format("127.0.0.1:{}", port), false, cert.string(), key.string());
      client->config.timeout_connect = 5;
      client->config.timeout = 5;
      return client;
    }

#ifdef __linux__
    /**
     * @brief Write an executable shell script into the scratch directory.
     *
     * @param name File name of the script.
     * @param body Shell commands run by the script, in the scratch directory.
     * @return Absolute path of the script, usable as a command line.
     */
    std::string script(const std::string &name, const std::string &body) const {
      const auto path = scratch / name;
      std::ofstream {path} << "#!/bin/sh\ncd '" << scratch.string() << "' || exit 1\n"
                           << body << '\n';
      fs::permissions(path, fs::perms::owner_all);
      return path.string();
    }

    /**
     * @brief Wait, for at most ten seconds, until a file in the scratch directory exists.
     *
     * @param name File name in the scratch directory.
     * @return `true` when the file appeared in time.
     */
    bool wait_for_file(const std::string &name) const {
      const auto deadline = std::chrono::steady_clock::now() + 10s;
      while (!fs::exists(scratch / name)) {
        if (std::chrono::steady_clock::now() > deadline) {
          return false;
        }
        std::this_thread::sleep_for(10ms);
      }
      return true;
    }

    /**
     * @brief Launch an app whose prep command waits, and run an action while it waits.
     *
     * @param name Base name for the client's certificate files.
     * @param credentials Generated certificate of the launching client.
     * @param during_prep Action run after the launch passed its checks and while its app prepares.
     * @return The launch response body and the app ID that runs once the launch answered.
     */
    std::pair<std::string, int> launch_with_prep_action(const std::string &name, const crypto::creds_t &credentials, const std::function<void()> &during_prep) {
      const auto prep = scratch / "prep.sh";
      std::ofstream {prep} << "#!/bin/sh\ncd '" << scratch.string() << "' || exit 1\ntouch prep-started\n"
                           << "i=0; while [ ! -e release ] && [ $i -lt 1000 ]; do sleep 0.01; i=$((i + 1)); done\n";
      fs::permissions(prep, fs::perms::owner_all);

      std::vector<proc::ctx_t> original_apps;
      original_apps.swap(proc::proc.get_apps());
      const auto restore = util::fail_guard([&original_apps]() {
        proc::proc.terminate();
        original_apps.swap(proc::proc.get_apps());
      });
      proc::ctx_t app {};
      app.id = "7";
      app.name = "Prepared";
      app.working_dir = scratch.string();
      app.prep_cmds.emplace_back(prep.string(), "", false);
      proc::proc.get_apps().push_back(std::move(app));

      const auto client = make_client(name, credentials);
      auto answer = std::async(std::launch::async, [&client]() {
        return client->request("GET", "/launch?appid=7&rikey=00112233445566778899aabbccddeeff&rikeyid=1&localAudioPlayMode=0")->content.string();
      });
      {
        const auto release = util::fail_guard([this]() {
          std::ofstream {scratch / "release"};
        });
        const auto deadline = std::chrono::steady_clock::now() + 10s;
        while (!fs::exists(scratch / "prep-started") && std::chrono::steady_clock::now() < deadline) {
          std::this_thread::sleep_for(10ms);
        }
        EXPECT_TRUE(fs::exists(scratch / "prep-started")) << "The launch never ran its prep command";
        during_prep();
      }
      auto body = answer.get();
      return {std::move(body), proc::proc.running()};
    }
#endif

    static constexpr auto prep_path = "/test-launch-session?rikey=00112233445566778899aabbccddeeff&rikeyid=1&appid=0";  ///< Safe launch preparation endpoint.
    std::jthread server_thread;  ///< Test HTTPS server worker.
    fs::path scratch;  ///< Private state and certificate directory.
    std::string original_state_file;  ///< State-file option restored after the test.
#ifdef __linux__
    bool original_usb = false;  ///< USB launch setting restored after the test.
#endif
  };

  /**
   * @brief A different handshake cannot replace the certificate on an existing request.
   */
  TEST_F(LaunchIdentityTest, LaunchRejectsDisabledPeerOnExistingConnection) {
    const auto first = crypto::gen_creds("First launch client", 2048);
    const auto second = crypto::gen_creds("Second launch client", 2048);
    const auto first_uuid = nvhttp::test_support::add_client("First", first.x509, true);
    ASSERT_FALSE(first_uuid.empty());
    ASSERT_FALSE(nvhttp::test_support::add_client("Second", second.x509, true).empty());
    const auto client_a = make_client("first", first);
    const auto client_b = make_client("second", second);

    ASSERT_EQ(client_a->request("GET", prep_path)->content.string(), "First\n" + first.x509);
    ASSERT_EQ(client_b->request("GET", prep_path)->content.string(), "Second\n" + second.x509);
    EXPECT_EQ(client_a->request("GET", prep_path)->content.string(), "First\n" + first.x509);

    ASSERT_TRUE(nvhttp::set_client_enabled(first_uuid, false));
    {
      // A new handshake from the disabled client is refused before any request handler runs.
      const auto reconnect = make_client("first-reconnect", first);
      const auto unauthorized = reconnect->request("GET", prep_path)->content.string();
      EXPECT_NE(unauthorized.find("status_code=\"401\""), std::string::npos) << unauthorized;
    }

    // Omit the launch parameters so even a regression returns before starting an app.
    const auto denied = client_a->request("GET", "/launch")->content.string();
    EXPECT_NE(denied.find("status_code=\"401\""), std::string::npos) << denied;
  }

  /**
   * @brief A connection whose certificate was removed cannot resume a session.
   */
  TEST_F(LaunchIdentityTest, ResumeRejectsUnpairedPeerOnExistingConnection) {
    const auto credentials = crypto::gen_creds("Resume client", 2048);
    const auto uuid = nvhttp::test_support::add_client("Resume", credentials.x509, true);
    ASSERT_FALSE(uuid.empty());
    const auto client = make_client("resume", credentials);

    ASSERT_EQ(client->request("GET", prep_path)->content.string(), "Resume\n" + credentials.x509);
    ASSERT_TRUE(nvhttp::unpair_client(uuid));
    const auto denied = client->request("GET", "/resume")->content.string();
    EXPECT_NE(denied.find("status_code=\"401\""), std::string::npos) << denied;
  }

  /**
   * @brief A client disabled after its handshake cannot use any GameStream route over its existing connection.
   */
  TEST_F(LaunchIdentityTest, DisabledPeerLosesEveryRouteOnExistingConnection) {
    const auto credentials = crypto::gen_creds("Route client", 2048);
    const auto uuid = nvhttp::test_support::add_client("Route", credentials.x509, true);
    ASSERT_FALSE(uuid.empty());

    {
      // An enabled client passes the gate and reaches the production handler, which rejects the incomplete request.
      const auto client = make_client("route-enabled", credentials);
      const auto allowed = client->request("GET", "/pair?phase=pairchallenge")->content.string();
      EXPECT_EQ(allowed.find("status_code=\"401\""), std::string::npos) << allowed;
      EXPECT_NE(allowed.find("status_code=\"400\""), std::string::npos) << allowed;
    }

    for (const std::string_view path : {"/cancel", "/serverinfo", "/applist", "/appasset?appid=1", "/pair?phase=pairchallenge", "/unknown"}) {
      SCOPED_TRACE(path);
      ASSERT_TRUE(nvhttp::set_client_enabled(uuid, true));
      // Routes close their connection after responding, so each route gets its own connection, established while the
      // client is enabled.
      const auto client = make_client("route", credentials);
      ASSERT_EQ(client->request("GET", prep_path)->content.string(), "Route\n" + credentials.x509);
      ASSERT_TRUE(nvhttp::set_client_enabled(uuid, false));
      const auto denied = client->request("GET", std::string {path})->content.string();
      EXPECT_NE(denied.find("status_code=\"401\""), std::string::npos) << denied;
    }
  }

  /**
   * @brief An enabled client receives the configured applications from `/applist`.
   */
  TEST_F(LaunchIdentityTest, EnabledPeerListsConfiguredApps) {
    const auto credentials = crypto::gen_creds("App list client", 2048);
    ASSERT_FALSE(nvhttp::test_support::add_client("Apps", credentials.x509, true).empty());

    // The route refreshes from the apps file first; a missing file leaves the configured list in place.
    const auto original_apps_file = config::stream.file_apps;
    config::stream.file_apps = (scratch / "missing-apps.json").string();
    std::vector<proc::ctx_t> original_apps;
    original_apps.swap(proc::proc.get_apps());
    const auto restore = util::fail_guard([&]() {
      original_apps.swap(proc::proc.get_apps());
      config::stream.file_apps = original_apps_file;
    });
    proc::ctx_t app;
    app.id = "31";
    app.name = "Listed App";
    proc::proc.get_apps().push_back(std::move(app));

    const auto client = make_client("apps", credentials);
    const auto listed = client->request("GET", "/applist")->content.string();
    EXPECT_NE(listed.find("status_code=\"200\""), std::string::npos) << listed;
    EXPECT_NE(listed.find("<AppTitle>Listed App</AppTitle>"), std::string::npos) << listed;
    EXPECT_NE(listed.find("<ID>31</ID>"), std::string::npos) << listed;
  }

  /**
   * @brief Raw TLS client that requests `/serverinfo` and then leaves the connection to the test.
   */
  struct serverinfo_tls_client_t {
    /**
     * @brief Connect with the given client certificate and read one `/serverinfo` response.
     *
     * @param port Loopback port of the HTTPS server.
     * @param credentials Client certificate and key presented during the handshake.
     */
    serverinfo_tls_client_t(unsigned short port, const crypto::creds_t &credentials):
        tls {make_context(credentials)} {
      stream.lowest_layer().connect(tcp::endpoint {boost::asio::ip::address_v4::loopback(), port});
      stream.handshake(boost::asio::ssl::stream_base::client);
      boost::asio::write(stream, boost::asio::buffer(std::string_view {"GET /serverinfo HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n"}));
      boost::asio::read_until(stream, boost::asio::dynamic_buffer(response), "</root>");
    }

    /**
     * @brief Create a client TLS context presenting the given certificate.
     *
     * @param credentials Client certificate and key.
     * @return Client TLS context.
     */
    static boost::asio::ssl::context make_context(const crypto::creds_t &credentials) {
      boost::asio::ssl::context context {boost::asio::ssl::context::tls_client};
      context.use_certificate(boost::asio::buffer(credentials.x509), boost::asio::ssl::context::pem);
      context.use_private_key(boost::asio::buffer(credentials.pkey), boost::asio::ssl::context::pem);
      return context;
    }

    /**
     * @brief Read TLS records until the stream ends.
     *
     * @return `boost::asio::error::eof` when the server's close_notify arrived, otherwise the error that ended the read.
     */
    boost::system::error_code read_until_tls_close() {
      boost::system::error_code ec;
      boost::asio::read(stream, boost::asio::dynamic_buffer(response), ec);
      return ec;
    }

    /**
     * @brief Wait until the server closes the TCP connection.
     *
     * @return Error that ended the raw socket read, `boost::asio::error::eof` for an orderly close.
     */
    boost::system::error_code wait_for_tcp_close() {
      std::array<char, 64> discard {};
      boost::system::error_code ec;
      while (!ec) {
        stream.next_layer().read_some(boost::asio::buffer(discard), ec);
      }
      return ec;
    }

    boost::asio::io_context io;  ///< I/O context for the blocking client socket.
    boost::asio::ssl::context tls;  ///< Client TLS context presenting the client certificate.
    boost::asio::ssl::stream<tcp::socket> stream {io, tls};  ///< TLS connection to the server.
    std::string response;  ///< Bytes received over TLS.
  };

  /**
   * @brief A peer that never answers the server's close_notify still gets it and does not hold up other clients.
   */
  TEST_F(LaunchIdentityTest, ClosingConnectionDoesNotWaitForSilentPeer) {
    const auto idle_credentials = crypto::gen_creds("Idle client", 2048);
    ASSERT_FALSE(nvhttp::test_support::add_client("Idle", idle_credentials.x509, true).empty());
    const auto other = crypto::gen_creds("Other client", 2048);
    ASSERT_FALSE(nvhttp::test_support::add_client("Other", other.x509, true).empty());

    // The server closes the connection after /serverinfo; this client neither answers nor closes its socket.
    serverinfo_tls_client_t idle {port, idle_credentials};
    // The server starts its shutdown timer when it closes the connection, right after sending this response.
    const auto closed = std::chrono::steady_clock::now();
    ASSERT_NE(idle.response.find("status_code=\"200\""), std::string::npos) << idle.response;

    const auto client = make_client("other", other);
    EXPECT_EQ(client->request("GET", prep_path)->content.string(), "Other\n" + other.x509);

    // Asio reports a received close_notify as a clean end of stream.
    EXPECT_EQ(idle.read_until_tls_close(), boost::asio::error::eof);
    // The server keeps waiting for the peer's close_notify until its shutdown timeout, then closes the socket.
    EXPECT_EQ(idle.wait_for_tcp_close(), boost::asio::error::eof);
    const auto elapsed = std::chrono::steady_clock::now() - closed;
    EXPECT_GT(elapsed, nvhttp::SunshineHTTPS::shutdown_timeout - 1s);
    EXPECT_LT(elapsed, nvhttp::SunshineHTTPS::shutdown_timeout + 3s);
  }

  /**
   * @brief A peer that answers the server's close_notify has its connection closed without waiting for the timeout.
   */
  TEST_F(LaunchIdentityTest, ClosingConnectionFinishesWhenPeerAnswers) {
    const auto credentials = crypto::gen_creds("Answering client", 2048);
    ASSERT_FALSE(nvhttp::test_support::add_client("Answering", credentials.x509, true).empty());

    serverinfo_tls_client_t peer {port, credentials};
    ASSERT_NE(peer.response.find("status_code=\"200\""), std::string::npos) << peer.response;
    EXPECT_EQ(peer.read_until_tls_close(), boost::asio::error::eof);

    boost::system::error_code shutdown_error;
    peer.stream.shutdown(shutdown_error);
    EXPECT_FALSE(shutdown_error) << shutdown_error.message();
    const auto start = std::chrono::steady_clock::now();
    EXPECT_EQ(peer.wait_for_tcp_close(), boost::asio::error::eof);
    EXPECT_LT(std::chrono::steady_clock::now() - start, nvhttp::SunshineHTTPS::shutdown_timeout - 2s);
  }

  /**
   * @brief Keep another enabled client's launch pending while that client's earlier stream still runs.
   *
   * The running stream makes `/launch` and `/resume` skip display setup and encoder probing, so a request reaches the
   * raise even without a GPU.
   */
  struct other_client_launch_t {
    /**
     * @brief Pair the other client, start its stream session and optionally raise its launch.
     *
     * @param credentials The other client's generated certificate.
     * @param raise_now Whether to raise the launch now rather than later through `raise()`.
     */
    explicit other_client_launch_t(const crypto::creds_t &credentials, bool raise_now = true) {
      uuid = nvhttp::test_support::add_client("Other", credentials.x509, true);
      paired = !uuid.empty();
      launch->id = 5150;
      launch->client_cert = credentials.x509;
      // Allocation derives stream keys from the launch key and IV that GameStream launches always provide.
      launch->gcm_key.resize(16);
      launch->iv.resize(16);
      session = stream::session::alloc(config, *launch);
      inserted = rtsp_stream::test_support::insert_session(session);
      if (raise_now) {
        raise();
      }
    }

    /**
     * @brief Raise the other client's launch so it waits for its RTSP handshake.
     */
    void raise() {
      raised = nvhttp::test_support::raise_launch(launch);
    }

    /**
     * @brief Clear the pending launch and remove the stream session.
     */
    ~other_client_launch_t() {
      rtsp_stream::launch_session_clear(launch->id);
      if (inserted) {
        rtsp_stream::test_support::remove_session(session);
      }
    }

    other_client_launch_t(const other_client_launch_t &) = delete;
    other_client_launch_t &operator=(const other_client_launch_t &) = delete;

    std::shared_ptr<rtsp_stream::launch_session_t> launch = std::make_shared<rtsp_stream::launch_session_t>();  ///< The pending launch.
    stream::config_t config {};  ///< Stream configuration used to allocate the session.
    std::shared_ptr<stream::session_t> session;  ///< The other client's running stream session.
    std::string uuid;  ///< The other client's paired-client UUID.
    bool paired = false;  ///< Whether the other client was paired.
    bool inserted = false;  ///< Whether the stream session joined the RTSP session list.
    bool raised = false;  ///< Whether the launch is pending.
  };

  /**
   * @brief A launch is refused while another client's launch waits for its RTSP handshake.
   */
  TEST_F(LaunchIdentityTest, LaunchRefusedWhileAnotherLaunchIsPending) {
    const other_client_launch_t pending {crypto::gen_creds("Pending launch client", 2048)};
    ASSERT_TRUE(pending.paired && pending.inserted && pending.raised);
    const auto credentials = crypto::gen_creds("Busy launch client", 2048);
    ASSERT_FALSE(nvhttp::test_support::add_client("Busy", credentials.x509, true).empty());

    const auto client = make_client("busy-launch", credentials);
    const auto answer = client->request("GET", "/launch?appid=0&rikey=00112233445566778899aabbccddeeff&rikeyid=1&localAudioPlayMode=1")->content.string();
    EXPECT_NE(answer.find("status_code=\"503\""), std::string::npos) << answer;
    EXPECT_NE(answer.find("Another launch is waiting for its stream to start"), std::string::npos) << answer;
    EXPECT_NE(answer.find("<gamesession>0</gamesession>"), std::string::npos) << answer;
    EXPECT_EQ(rtsp_stream::test_support::pending_launch(), pending.launch) << "The other client's launch must stay pending";
    EXPECT_EQ(client->request("GET", "/test-host-audio")->content.string(), "0") << "A refused launch must not change the host audio choice";
  }

#ifdef __linux__
  /**
   * @brief A launch is refused while the closing app's undo commands run, before it configures the display.
   *
   * The finishing terminate reverts the display configuration, so a launch let through during the undo commands would
   * stream on a reverted display.
   */
  TEST_F(LaunchIdentityTest, LaunchRefusedWhileAppUndoes) {
    std::vector<proc::ctx_t> original_apps;
    original_apps.swap(proc::proc.get_apps());
    const auto restore = util::fail_guard([&original_apps]() {
      proc::proc.terminate();
      original_apps.swap(proc::proc.get_apps());
    });
    proc::ctx_t app {};
    app.id = "7";
    app.name = "Undoing";
    app.working_dir = scratch.string();
    app.prep_cmds.emplace_back(script("do.sh", "exit 0"), script("undo.sh", "touch undo-started\ni=0; while [ ! -e release ] && [ $i -lt 1000 ]; do sleep 0.01; i=$((i + 1)); done"), false);
    proc::proc.get_apps().push_back(std::move(app));
    ASSERT_EQ(proc::proc.execute(7, std::make_shared<rtsp_stream::launch_session_t>()), 0);
    // A running stream makes the launch skip display setup and encoder probing.
    const other_client_launch_t streaming {crypto::gen_creds("Streaming client", 2048), false};
    ASSERT_TRUE(streaming.paired && streaming.inserted);
    const auto credentials = crypto::gen_creds("Early launch client", 2048);
    ASSERT_FALSE(nvhttp::test_support::add_client("Early", credentials.x509, true).empty());

    const std::jthread stop {[]() {
      proc::proc.terminate();
    }};
    const auto release = util::fail_guard([this]() {
      std::ofstream {scratch / "release"};
    });
    ASSERT_TRUE(wait_for_file("undo-started"));

    const auto client = make_client("early-launch", credentials);
    const auto answer = client->request("GET", "/launch?appid=0&rikey=00112233445566778899aabbccddeeff&rikeyid=1&localAudioPlayMode=0")->content.string();
    EXPECT_NE(answer.find("status_code=\"503\""), std::string::npos) << answer;
    EXPECT_NE(answer.find("The running app is stopping"), std::string::npos) << answer;
    EXPECT_NE(answer.find("<gamesession>0</gamesession>"), std::string::npos) << answer;
    EXPECT_EQ(rtsp_stream::test_support::pending_launch(), nullptr) << "A refused launch must not be pending";
  }

  /**
   * @brief A resume is refused while the app waits to exit after a terminate, before it configures the display.
   */
  TEST_F(LaunchIdentityTest, ResumeRefusedWhileAppStops) {
    std::vector<proc::ctx_t> original_apps;
    original_apps.swap(proc::proc.get_apps());
    const auto restore = util::fail_guard([&original_apps]() {
      proc::proc.terminate();
      original_apps.swap(proc::proc.get_apps());
    });
    proc::ctx_t app {};
    app.id = "7";
    app.name = "Stopping";
    app.working_dir = scratch.string();
    // The app records the terminate's stop request and keeps running until released.
    app.cmd = script("app.sh", "trap 'touch term' TERM\ntouch alive\nwhile [ ! -e release ]; do sleep 0.05; done");
    app.exit_timeout = 30s;
    proc::proc.get_apps().push_back(std::move(app));
    ASSERT_EQ(proc::proc.execute(7, std::make_shared<rtsp_stream::launch_session_t>()), 0);
    ASSERT_TRUE(wait_for_file("alive"));
    // A running stream makes the resume skip display setup and encoder probing.
    const other_client_launch_t streaming {crypto::gen_creds("Streaming client", 2048), false};
    ASSERT_TRUE(streaming.paired && streaming.inserted);
    const auto credentials = crypto::gen_creds("Late resume client", 2048);
    ASSERT_FALSE(nvhttp::test_support::add_client("Late", credentials.x509, true).empty());

    const std::jthread stop {[]() {
      proc::proc.terminate();
    }};
    const auto release = util::fail_guard([this]() {
      std::ofstream {scratch / "release"};
    });
    ASSERT_TRUE(wait_for_file("term")) << "The terminate never asked the app to stop";

    const auto client = make_client("late-resume", credentials);
    const auto answer = client->request("GET", "/resume?rikey=00112233445566778899aabbccddeeff&rikeyid=1")->content.string();
    EXPECT_NE(answer.find("status_code=\"503\""), std::string::npos) << answer;
    EXPECT_NE(answer.find("The running app is stopping"), std::string::npos) << answer;
    EXPECT_NE(answer.find("<resume>0</resume>"), std::string::npos) << answer;
    EXPECT_EQ(rtsp_stream::test_support::pending_launch(), nullptr) << "A refused resume must not be pending";
  }

  /**
   * @brief A launch that another launch overtakes while its app prepares is refused, and its app is terminated.
   *
   * The other launch is raised while this launch's prep command runs, after this launch passed its pending check, as
   * could happen if the HTTPS server ran more than one thread.
   */
  TEST_F(LaunchIdentityTest, LaunchRefusedWhenAnotherLaunchIsRaisedDuringPrep) {
    other_client_launch_t pending {crypto::gen_creds("Overtaking launch client", 2048), false};
    ASSERT_TRUE(pending.paired && pending.inserted);
    const auto credentials = crypto::gen_creds("Overtaken launch client", 2048);
    ASSERT_FALSE(nvhttp::test_support::add_client("Overtaken", credentials.x509, true).empty());

    const auto [body, running] = launch_with_prep_action("overtaken-launch", credentials, [&pending]() {
      pending.raise();
    });
    EXPECT_TRUE(pending.raised);
    EXPECT_NE(body.find("status_code=\"503\""), std::string::npos) << body;
    EXPECT_NE(body.find("<gamesession>0</gamesession>"), std::string::npos) << body;
    EXPECT_EQ(rtsp_stream::test_support::pending_launch(), pending.launch) << "The overtaking launch must stay pending";
    EXPECT_EQ(running, 0) << "The refused launch must terminate the app it started";
  }

  /**
   * @brief A launch whose client is disabled while its app prepares is refused, and its app is terminated.
   */
  TEST_F(LaunchIdentityTest, LaunchRefusedWhenClientIsDisabledDuringPrep) {
    // A running stream session makes the launch skip display setup and encoder probing.
    const other_client_launch_t streaming {crypto::gen_creds("Streaming client", 2048), false};
    ASSERT_TRUE(streaming.paired && streaming.inserted);
    const auto credentials = crypto::gen_creds("Disabled launch client", 2048);
    const auto uuid = nvhttp::test_support::add_client("Disabled", credentials.x509, true);
    ASSERT_FALSE(uuid.empty());

    const auto [body, running] = launch_with_prep_action("disabled-launch", credentials, [&uuid]() {
      EXPECT_TRUE(nvhttp::set_client_enabled(uuid, false));
    });
    EXPECT_NE(body.find("status_code=\"403\""), std::string::npos) << body;
    EXPECT_NE(body.find("<gamesession>0</gamesession>"), std::string::npos) << body;
    EXPECT_EQ(rtsp_stream::test_support::pending_launch(), nullptr) << "A disabled client's launch must not be pending";
    EXPECT_EQ(running, 0) << "The refused launch must terminate the app it started";
  }
#endif

  /**
   * @brief A resume is refused while another client's launch waits for its RTSP handshake, and the app keeps running.
   */
  TEST_F(LaunchIdentityTest, ResumeRefusedWhileAnotherLaunchIsPending) {
    std::vector<proc::ctx_t> original_apps;
    original_apps.swap(proc::proc.get_apps());
    const auto restore = util::fail_guard([&original_apps]() {
      proc::proc.terminate();
      original_apps.swap(proc::proc.get_apps());
    });
    proc::ctx_t desktop {};
    desktop.id = "5";
    desktop.name = "Busy desktop";
    proc::proc.get_apps().push_back(std::move(desktop));
    ASSERT_EQ(proc::proc.execute(5, std::make_shared<rtsp_stream::launch_session_t>()), 0);

    const other_client_launch_t pending {crypto::gen_creds("Pending resume client", 2048)};
    ASSERT_TRUE(pending.paired && pending.inserted && pending.raised);
    const auto credentials = crypto::gen_creds("Busy resume client", 2048);
    ASSERT_FALSE(nvhttp::test_support::add_client("Busy", credentials.x509, true).empty());

    const auto client = make_client("busy-resume", credentials);
    const auto answer = client->request("GET", "/resume?rikey=00112233445566778899aabbccddeeff&rikeyid=1")->content.string();
    EXPECT_NE(answer.find("status_code=\"503\""), std::string::npos) << answer;
    EXPECT_NE(answer.find("Another launch is waiting for its stream to start"), std::string::npos) << answer;
    EXPECT_NE(answer.find("<resume>0</resume>"), std::string::npos) << answer;
    EXPECT_EQ(rtsp_stream::test_support::pending_launch(), pending.launch) << "The other client's launch must stay pending";
    EXPECT_EQ(proc::proc.running(), 5) << "A refused resume must leave the running app alone";
  }

  /**
   * @brief A client's new launch replaces its own launch that still waits for its RTSP handshake.
   */
  TEST_F(LaunchIdentityTest, LaunchReplacesOwnPendingLaunch) {
    const auto credentials = crypto::gen_creds("Retrying launch client", 2048);
    const other_client_launch_t pending {credentials};
    ASSERT_TRUE(pending.paired && pending.inserted && pending.raised);

    const auto client = make_client("retrying-launch", credentials);
    const auto answer = client->request("GET", "/launch?appid=0&rikey=00112233445566778899aabbccddeeff&rikeyid=1&localAudioPlayMode=0")->content.string();
    EXPECT_NE(answer.find("status_code=\"200\""), std::string::npos) << answer;
    EXPECT_NE(answer.find("<gamesession>1</gamesession>"), std::string::npos) << answer;
    const auto replacement = rtsp_stream::test_support::pending_launch();
    ASSERT_NE(replacement, nullptr);
    EXPECT_NE(replacement, pending.launch) << "The retry must replace the client's earlier launch";
    EXPECT_EQ(replacement->client_cert, credentials.x509);
  }

  /**
   * @brief A client's resume replaces its own launch that still waits for its RTSP handshake, and the app keeps running.
   */
  TEST_F(LaunchIdentityTest, ResumeReplacesOwnPendingLaunch) {
    std::vector<proc::ctx_t> original_apps;
    original_apps.swap(proc::proc.get_apps());
    const auto restore = util::fail_guard([&original_apps]() {
      proc::proc.terminate();
      original_apps.swap(proc::proc.get_apps());
    });
    proc::ctx_t desktop {};
    desktop.id = "5";
    desktop.name = "Retried desktop";
    proc::proc.get_apps().push_back(std::move(desktop));
    ASSERT_EQ(proc::proc.execute(5, std::make_shared<rtsp_stream::launch_session_t>()), 0);

    const auto credentials = crypto::gen_creds("Retrying resume client", 2048);
    const other_client_launch_t pending {credentials};
    ASSERT_TRUE(pending.paired && pending.inserted && pending.raised);

    const auto client = make_client("retrying-resume", credentials);
    const auto answer = client->request("GET", "/resume?rikey=00112233445566778899aabbccddeeff&rikeyid=1")->content.string();
    EXPECT_NE(answer.find("status_code=\"200\""), std::string::npos) << answer;
    EXPECT_NE(answer.find("<resume>1</resume>"), std::string::npos) << answer;
    const auto replacement = rtsp_stream::test_support::pending_launch();
    ASSERT_NE(replacement, nullptr);
    EXPECT_NE(replacement, pending.launch) << "The retry must replace the client's earlier launch";
    EXPECT_EQ(replacement->client_cert, credentials.x509);
    EXPECT_EQ(proc::proc.running(), 5) << "The resumed app must keep running";
  }

  /**
   * @brief A launch replaces a pending launch whose client was disabled or unpaired, since that launch cannot stream.
   */
  TEST_F(LaunchIdentityTest, LaunchReplacesPendingLaunchOfRevokedClient) {
    for (const bool unpair : {false, true}) {
      SCOPED_TRACE(unpair ? "unpaired" : "disabled");
      const other_client_launch_t pending {crypto::gen_creds("Revoked launch client", 2048)};
      ASSERT_TRUE(pending.paired && pending.inserted && pending.raised);
      ASSERT_TRUE(unpair ? nvhttp::unpair_client(pending.uuid) : nvhttp::set_client_enabled(pending.uuid, false));
      const auto credentials = crypto::gen_creds("Waiting launch client", 2048);
      ASSERT_FALSE(nvhttp::test_support::add_client("Waiting", credentials.x509, true).empty());

      const auto client = make_client(unpair ? "after-unpair" : "after-disable", credentials);
      const auto answer = client->request("GET", "/launch?appid=0&rikey=00112233445566778899aabbccddeeff&rikeyid=1&localAudioPlayMode=0")->content.string();
      EXPECT_NE(answer.find("status_code=\"200\""), std::string::npos) << answer;
      EXPECT_NE(answer.find("<gamesession>1</gamesession>"), std::string::npos) << answer;
      const auto replacement = rtsp_stream::test_support::pending_launch();
      ASSERT_NE(replacement, nullptr);
      EXPECT_EQ(replacement->client_cert, credentials.x509) << "The enabled client's launch must replace the revoked one";
      rtsp_stream::launch_session_clear(replacement->id);
    }
  }

  /**
   * @brief A cancel discards the launch that waits for its RTSP handshake, along with every stream and the app.
   */
  TEST_F(LaunchIdentityTest, CancelDiscardsPendingLaunch) {
    const auto pending_credentials = crypto::gen_creds("Cancelled launch client", 2048);
    ASSERT_FALSE(nvhttp::test_support::add_client("Cancelled", pending_credentials.x509, true).empty());
    auto pending = std::make_shared<rtsp_stream::launch_session_t>();
    pending->id = 6160;
    pending->client_cert = pending_credentials.x509;
    ASSERT_TRUE(nvhttp::test_support::raise_launch(pending));
    const auto credentials = crypto::gen_creds("Cancelling client", 2048);
    ASSERT_FALSE(nvhttp::test_support::add_client("Cancelling", credentials.x509, true).empty());

    const auto client = make_client("cancelling", credentials);
    const auto answer = client->request("GET", "/cancel")->content.string();
    EXPECT_NE(answer.find("<cancel>1</cancel>"), std::string::npos) << answer;
    EXPECT_EQ(rtsp_stream::test_support::pending_launch(), nullptr) << "A cancel must not leave a launch pending";
  }

  /**
   * @brief A launch refused for a missing parameter reports its result in `gamesession`, as launch responses do.
   */
  TEST_F(LaunchIdentityTest, LaunchMissingParameterReportsGamesession) {
    const auto credentials = crypto::gen_creds("Incomplete launch client", 2048);
    ASSERT_FALSE(nvhttp::test_support::add_client("Incomplete", credentials.x509, true).empty());

    const auto client = make_client("incomplete-launch", credentials);
    const auto answer = client->request("GET", "/launch?appid=0")->content.string();
    EXPECT_NE(answer.find("status_code=\"400\""), std::string::npos) << answer;
    EXPECT_NE(answer.find("<gamesession>0</gamesession>"), std::string::npos) << answer;
    EXPECT_EQ(answer.find("<resume>"), std::string::npos) << answer;
  }

  /**
   * @brief A launch refused because an app already runs reports its result in `gamesession`, as launch responses do.
   */
  TEST_F(LaunchIdentityTest, LaunchWhileAppRunsReportsGamesession) {
    std::vector<proc::ctx_t> original_apps;
    original_apps.swap(proc::proc.get_apps());
    const auto restore = util::fail_guard([&original_apps]() {
      proc::proc.terminate();
      original_apps.swap(proc::proc.get_apps());
    });
    proc::ctx_t desktop {};
    desktop.id = "5";
    desktop.name = "Running desktop";
    proc::proc.get_apps().push_back(std::move(desktop));
    ASSERT_EQ(proc::proc.execute(5, std::make_shared<rtsp_stream::launch_session_t>()), 0);
    const auto credentials = crypto::gen_creds("Second launch client", 2048);
    ASSERT_FALSE(nvhttp::test_support::add_client("Second", credentials.x509, true).empty());

    const auto client = make_client("second-launch", credentials);
    const auto answer = client->request("GET", "/launch?appid=5&rikey=00112233445566778899aabbccddeeff&rikeyid=1&localAudioPlayMode=0")->content.string();
    EXPECT_NE(answer.find("status_code=\"400\""), std::string::npos) << answer;
    EXPECT_NE(answer.find("<gamesession>0</gamesession>"), std::string::npos) << answer;
    EXPECT_EQ(answer.find("<resume>"), std::string::npos) << answer;
  }

  /**
   * @brief A resume refused for lacking mandatory encryption reports its result in `resume`, as resume responses do.
   */
  TEST_F(LaunchIdentityTest, ResumeWithoutMandatoryEncryptionReportsResume) {
    std::vector<proc::ctx_t> original_apps;
    original_apps.swap(proc::proc.get_apps());
    const auto original_encryption = std::exchange(config::stream.lan_encryption_mode, config::ENCRYPTION_MODE_MANDATORY);
    const auto restore = util::fail_guard([&original_apps, original_encryption]() {
      config::stream.lan_encryption_mode = original_encryption;
      proc::proc.terminate();
      original_apps.swap(proc::proc.get_apps());
    });
    proc::ctx_t desktop {};
    desktop.id = "5";
    desktop.name = "Encrypted desktop";
    proc::proc.get_apps().push_back(std::move(desktop));
    ASSERT_EQ(proc::proc.execute(5, std::make_shared<rtsp_stream::launch_session_t>()), 0);
    // A running stream makes the resume skip display setup and encoder probing.
    const other_client_launch_t streaming {crypto::gen_creds("Streaming client", 2048), false};
    ASSERT_TRUE(streaming.paired && streaming.inserted);
    const auto credentials = crypto::gen_creds("Unencrypted resume client", 2048);
    ASSERT_FALSE(nvhttp::test_support::add_client("Unencrypted", credentials.x509, true).empty());

    const auto client = make_client("unencrypted-resume", credentials);
    const auto answer = client->request("GET", "/resume?rikey=00112233445566778899aabbccddeeff&rikeyid=1")->content.string();
    EXPECT_NE(answer.find("status_code=\"403\""), std::string::npos) << answer;
    EXPECT_NE(answer.find("<resume>0</resume>"), std::string::npos) << answer;
    EXPECT_EQ(answer.find("<gamesession>"), std::string::npos) << answer;
  }

  /**
   * @brief A prepared launch is raised for RTSP only while its client is still enabled.
   */
  TEST_F(LaunchIdentityTest, RaiseRequiresEnabledClient) {
    const auto credentials = crypto::gen_creds("Raise client", 2048);
    const auto uuid = nvhttp::test_support::add_client("Raise", credentials.x509, true);
    ASSERT_FALSE(uuid.empty());
    auto session = std::make_shared<rtsp_stream::launch_session_t>();
    session->id = 4242;
    session->client_cert = credentials.x509;
    ASSERT_EQ(rtsp_stream::test_support::pending_launch(), nullptr);

    ASSERT_TRUE(nvhttp::set_client_enabled(uuid, false));
    EXPECT_FALSE(nvhttp::test_support::raise_launch(session));
    EXPECT_EQ(rtsp_stream::test_support::pending_launch(), nullptr);

    ASSERT_TRUE(nvhttp::set_client_enabled(uuid, true));
    EXPECT_TRUE(nvhttp::test_support::raise_launch(session));
    EXPECT_EQ(rtsp_stream::test_support::pending_launch(), session);
    rtsp_stream::launch_session_clear(session->id);
    EXPECT_EQ(rtsp_stream::test_support::pending_launch(), nullptr);
  }

#ifdef __linux__
  /**
   * @brief Rejected launch preparation leaves a USB token usable by its next enabled requester.
   */
  TEST_F(LaunchIdentityTest, DisabledPeerCannotClaimUsbVideoToken) {
    const auto first = crypto::gen_creds("First USB client", 2048);
    const auto second = crypto::gen_creds("Second USB client", 2048);
    const auto first_uuid = nvhttp::test_support::add_client("First", first.x509, true);
    ASSERT_FALSE(first_uuid.empty());
    ASSERT_FALSE(nvhttp::test_support::add_client("Second", second.x509, true).empty());
    const auto client_a = make_client("first", first);
    const auto client_b = make_client("second", second);

    ASSERT_EQ(client_a->request("GET", prep_path)->content.string(), "First\n" + first.x509);
    ASSERT_EQ(client_b->request("GET", prep_path)->content.string(), "Second\n" + second.x509);
    ASSERT_TRUE(nvhttp::set_client_enabled(first_uuid, false));

    auto channel = std::make_shared<usb_stream_tunnel::video_channel>();
    const auto token = uuid_util::uuid_t::generate().string();
    usb_stream_tunnel::test_support::offer_video(token, channel, std::chrono::steady_clock::now() + 1min);
    const SimpleWeb::CaseInsensitiveMultimap headers {{std::string {usb_stream_tunnel::video_launch_header}, token}};
    const auto refused = client_a->request("GET", prep_path, {}, headers)->content.string();
    EXPECT_NE(refused.find("status_code=\"401\""), std::string::npos) << refused;
    EXPECT_FALSE(channel->claimed.load());
    EXPECT_EQ(client_b->request("GET", prep_path, {}, headers)->content.string(), "Second\n" + second.x509);
    EXPECT_TRUE(channel->claimed.load());

    // The production launch handler binds tokens for the requesting client; an unknown token stops it before setup.
    const SimpleWeb::CaseInsensitiveMultimap unknown_token {{std::string {usb_stream_tunnel::video_launch_header}, uuid_util::uuid_t::generate().string()}};
    const auto invalid = client_b->request("GET", "/launch?rikey=00112233445566778899aabbccddeeff&rikeyid=1&localAudioPlayMode=0&appid=0", {}, unknown_token)->content.string();
    EXPECT_NE(invalid.find("Direct USB video token is invalid or expired"), std::string::npos) << invalid;
  }
#endif

  /**
   * @brief Check that HTTPS callbacks retain the server's lifetime guard.
   */
  struct HttpsHandlerLifetimeTest: NvhttpHttpsTest {
    /**
     * @brief Stop the server and join the thread waiting for its callback guard.
     */
    void TearDown() override {
      NvhttpHttpsTest::TearDown();
      if (stop_thread.joinable()) {
        stop_thread.join();
      }
    }

    /**
     * @brief Check that stopping the scope runner waits until the error callback exits.
     *
     * @param callback_error Error delivered by the real accept or TLS handshake operation.
     */
    void check_handler_guard(const boost::system::error_code &callback_error) {
      EXPECT_TRUE(callback_error);
      ++error_callbacks;
      std::promise<void> stopping;
      auto stopping_future = stopping.get_future();
      std::promise<void> stopped;
      stopped_future = stopped.get_future();
      stop_thread = std::jthread([this, stopping = std::move(stopping), stopped = std::move(stopped)]() mutable {
        stopping.set_value();
        handler_scope->stop();
        stopped.set_value();
      });
      stopping_future.wait();
      EXPECT_EQ(stopped_future.wait_for(50ms), std::future_status::timeout);
    }

    std::jthread stop_thread;  ///< Concurrent attempt to stop the handler scope.
    std::future<void> stopped_future;  ///< Signals that all callback guards have been released.
    int error_callbacks = 0;  ///< Number of errors delivered while testing a handler.
  };

  /**
   * @brief Canceling a pending accept holds the server guard through its error callback.
   */
  TEST_F(HttpsHandlerLifetimeTest, AcceptErrorRetainsGuardUntilCallbackReturns) {
    server->on_error = [this](auto, const auto &callback_error) {
      check_handler_guard(callback_error);
    };
    server->stop();
    server->io_service->run_for(2s);
    ASSERT_EQ(error_callbacks, 1);
    ASSERT_TRUE(stopped_future.valid());
    EXPECT_EQ(stopped_future.wait_for(2s), std::future_status::ready);
  }

  /**
   * @brief A failed TLS handshake holds the server guard through its error callback.
   */
  TEST_F(HttpsHandlerLifetimeTest, HandshakeErrorRetainsGuardUntilCallbackReturns) {
    server->on_error = [this](auto, const auto &callback_error) {
      check_handler_guard(callback_error);
    };
    boost::asio::io_context client_io;
    tcp::socket client {client_io};
    client.connect({boost::asio::ip::address_v4::loopback(), port});
    client.close();
    server->io_service->run_for(2s);
    ASSERT_EQ(error_callbacks, 1);
    ASSERT_TRUE(stopped_future.valid());
    EXPECT_EQ(stopped_future.wait_for(2s), std::future_status::ready);
  }

  /**
   * @brief A stopped server scope prevents a canceled accept from dispatching an error.
   */
  TEST_F(HttpsHandlerLifetimeTest, StoppedScopeSkipsAcceptCallback) {
    server->on_error = [this](auto, const auto &) {
      ++error_callbacks;
    };
    handler_scope->stop();
    server->stop();
    server->io_service->run_for(2s);
    EXPECT_EQ(error_callbacks, 0);
  }

  /**
   * @brief A stopped server scope prevents an outstanding handshake from dispatching an error.
   */
  TEST_F(HttpsHandlerLifetimeTest, StoppedScopeSkipsHandshakeCallback) {
    server->on_error = [this](auto, const auto &) {
      ++error_callbacks;
    };
    boost::asio::io_context client_io;
    tcp::socket client {client_io};
    client.connect({boost::asio::ip::address_v4::loopback(), port});
    server->io_service->poll();
    handler_scope->stop();
    client.close();
    server->io_service->run_for(2s);
    EXPECT_EQ(error_callbacks, 0);
  }

  /**
   * @brief Serve test images through the production HTTPS handler, preserving any existing fallback image.
   */
  struct AppAssetTest: NvhttpHttpsTest {
    /**
     * @brief Start the server and isolate the app registry and fallback image.
     */
    void SetUp() override {
      ASSERT_NO_FATAL_FAILURE(NvhttpHttpsTest::SetUp());
      original_apps.swap(proc::proc.get_apps());
      apps_saved = true;

      const auto fixture_dir = fs::path {SUNSHINE_TEST_BIN_DIR} / ("appasset-" + uuid_util::uuid_t::generate().string());
      ASSERT_TRUE(fs::create_directory(fixture_dir));
      scratch = fixture_dir;
      fs::create_directories(fallback.parent_path());
      if (fs::exists(fs::symlink_status(fallback))) {
        fs::rename(fallback, scratch / "original.png");
        fallback_saved = true;
      }
      fallback_isolated = true;
    }

    /**
     * @brief Restore the original fallback and app registry and remove test files.
     */
    void TearDown() override {
      if (apps_saved) {
        original_apps.swap(proc::proc.get_apps());
      }
      std::error_code ec;
      if (fallback_isolated) {
        fs::remove(fallback, ec);
        EXPECT_FALSE(ec) << ec.message();
      }
      if (fallback_saved) {
        fs::rename(scratch / "original.png", fallback, ec);
        EXPECT_FALSE(ec) << ec.message();
      }
      if (!scratch.empty() && !ec) {
        fs::remove_all(scratch, ec);
        EXPECT_FALSE(ec) << ec.message();
      }
      NvhttpHttpsTest::TearDown();
    }

    /**
     * @brief Configure an application with the given cover image.
     * @param path Path to the configured PNG.
     */
    void configure_image(const fs::path &path) {
      proc::ctx_t app;
      app.id = "1";
      app.image_path = path.string();
      proc::proc.get_apps().push_back(std::move(app));
    }

    /**
     * @brief Check the response status, framing and payload over HTTPS.
     * @param status Expected HTTP status line after the version.
     * @param body Expected response bytes.
     */
    void expect_asset(std::string_view status, std::string_view body = {}) {
      std::shared_ptr<SimpleWeb::Client<SimpleWeb::HTTPS>::Response> response;
      SimpleWeb::error_code request_error;
      SimpleWeb::Client<SimpleWeb::HTTPS> client {std::format("127.0.0.1:{}", port), false};
      client.io_service = std::make_shared<boost::asio::io_context>();
      client.config.timeout_connect = 5;
      client.config.timeout = 5;
      std::jthread server_thread {[this]() {
        server->io_service->run();
      }};
      auto stop_io = util::fail_guard([&]() {
        client.stop();
        server->io_service->stop();
      });
      client.request("GET", "/appasset?appid=1", {}, [&](auto result, const auto &ec) {
        response = std::move(result);
        request_error = ec;
        client.io_service->stop();
      });
      client.io_service->run_for(6s);

      ASSERT_TRUE(response) << "Timed out waiting for an app asset response";
      ASSERT_FALSE(request_error) << request_error.message();
      EXPECT_EQ(response->status_code, status);
      const auto length = response->header.find("Content-Length");
      ASSERT_NE(length, response->header.end());
      EXPECT_EQ(length->second, std::to_string(body.size()));
      EXPECT_EQ(response->content.string(), body);
      if (!body.empty()) {
        const auto type = response->header.find("Content-Type");
        ASSERT_NE(type, response->header.end());
        EXPECT_EQ(type->second, "image/png");
      }
    }

    static constexpr std::string_view png {"\x{89}PNG\r\n\x{1a}\n\x{00}image", 14};  ///< PNG signature followed by binary fixture bytes.
    const fs::path fallback {DEFAULT_APP_IMAGE_PATH};  ///< Default image in the test asset directory.
    fs::path scratch;  ///< Private fixture directory.
    std::vector<proc::ctx_t> original_apps;  ///< App registry before setup.
    bool apps_saved = false;  ///< Whether setup swapped out the app registry.
    bool fallback_saved = false;  ///< Whether setup moved an existing fallback into the fixture directory.
    bool fallback_isolated = false;  ///< Whether setup is free to use the fallback path.
  };

  /**
   * @brief Return a framed 404 when the configured and fallback images are missing.
   */
  TEST_F(AppAssetTest, MissingFallbackReturnsNotFound) {
    configure_image(scratch / "missing.png");
    expect_asset("404 Not Found");
  }

  /**
   * @brief Preserve a valid custom cover's content type, length and bytes.
   */
  TEST_F(AppAssetTest, ServesReadableCustomImage) {
    const auto image = scratch / "cover.png";
    ASSERT_TRUE((std::ofstream {image, std::ios::binary} << png));
    configure_image(image);
    expect_asset("200 OK", png);
  }

  /**
   * @brief Return a framed 500 when the fallback path names a directory.
   */
  TEST_F(AppAssetTest, RejectsNonRegularFallback) {
    ASSERT_TRUE(fs::create_directory(fallback));
    expect_asset("500 Internal Server Error");
  }

  /**
   * @brief Return a framed 500 when the fallback exists but cannot be opened.
   */
  TEST_F(AppAssetTest, RejectsUnreadableFallback) {
    ASSERT_TRUE((std::ofstream {fallback, std::ios::binary} << png));
#ifdef _WIN32
    const auto lock = CreateFileW(fallback.c_str(), GENERIC_READ, 0, nullptr, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
    ASSERT_NE(lock, INVALID_HANDLE_VALUE);
    auto release_lock = util::fail_guard([lock]() {
      CloseHandle(lock);
    });
#else
    fs::permissions(fallback, fs::perms::none);
    if (std::ifstream {fallback, std::ios::binary}) {
      GTEST_SKIP() << "The test process can read files with no permissions";
    }
#endif
    expect_asset("500 Internal Server Error");
  }

#ifndef _WIN32
  /**
   * @brief Use the default cover when the configured path cannot be resolved.
   */
  TEST_F(AppAssetTest, UsesFallbackWhenCustomLookupFails) {
    const auto image = scratch / "loop.png";
    fs::create_symlink(image.filename(), image);
    ASSERT_TRUE((std::ofstream {fallback, std::ios::binary} << png));
    configure_image(image);
    expect_asset("200 OK", png);
  }

  /**
   * @brief Return 500 when looking up the fallback fails with a filesystem error.
   */
  TEST_F(AppAssetTest, ReportsFallbackLookupError) {
    fs::create_symlink(fallback.filename(), fallback);
    expect_asset("500 Internal Server Error");
  }
#endif
}  // namespace
