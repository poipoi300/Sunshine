/**
 * @file tests/unit/test_rtsp.cpp
 * @brief Verify RTSP response handlers through their common dispatcher signature.
 */

// local includes
// Include before test helpers so transitive atomic includes cannot hide C++ templates inside C linkage.
#include <src/compat/moonlight.h>

// test includes
#include "../tests_common.h"

// standard includes
#include <array>
#include <atomic>
#include <filesystem>
#include <format>
#include <memory>
#include <string>
#include <system_error>
#include <thread>
#include <utility>
#include <vector>

// lib includes
#include <boost/asio.hpp>
extern "C" {
#include <moonlight-common-c/src/Rtsp.h>
}

// local includes
#include <src/audio.h>
#include <src/config.h>
#include <src/input.h>
#include <src/nvhttp.h>
#include <src/platform/common.h>
#include <src/platform/virtualhid_input.h>
#include <src/rtsp.h>
#include <src/stream.h>
#ifdef __linux__
  #include <src/usb_stream_tunnel.h>
#endif
#include <src/uuid.h>
#include <src/video.h>

namespace {
  /**
   * @brief One enabled paired client in pairing state redirected to a scratch file for the object's lifetime.
   */
  struct scoped_paired_client_t {
    /**
     * @brief Redirect the pairing state and pair one generated client.
     */
    scoped_paired_client_t():
        scratch {std::filesystem::path {SUNSHINE_TEST_BIN_DIR} / ("rtsp-pairing-" + uuid_util::uuid_t::generate().string())},
        credentials {crypto::gen_creds("RTSP client", 2048)} {
      std::filesystem::create_directory(scratch);
      original_state_file = std::exchange(config::nvhttp.file_state, (scratch / "state.json").string());
      nvhttp::test_support::reset_client_state();
      uuid = nvhttp::test_support::add_client("RTSP", credentials.x509, true);
    }

    /**
     * @brief Drop the synthetic pairing state and restore the state file option.
     */
    ~scoped_paired_client_t() {
      nvhttp::test_support::reset_client_state();
      config::nvhttp.file_state = original_state_file;
      std::error_code ec;
      std::filesystem::remove_all(scratch, ec);
    }

    scoped_paired_client_t(const scoped_paired_client_t &) = delete;
    scoped_paired_client_t &operator=(const scoped_paired_client_t &) = delete;

    std::filesystem::path scratch;  ///< Private directory holding the redirected state file.
    crypto::creds_t credentials;  ///< Generated client certificate and key.
    std::string original_state_file;  ///< State file option restored on destruction.
    std::string uuid;  ///< Paired client identifier.
  };
}  // namespace

/**
 * @brief A streaming session joins the RTSP session list only while its client is still enabled.
 */
TEST(RtspSessionAuthorizationTest, InsertRequiresEnabledClient) {
  scoped_paired_client_t client;
  ASSERT_FALSE(client.uuid.empty());
  rtsp_stream::launch_session_t launch_session {};
  launch_session.client_cert = client.credentials.x509;
  // Allocation derives stream keys from the launch key and IV that GameStream launches always provide.
  launch_session.gcm_key.resize(16);
  launch_session.iv.resize(16);
  stream::config_t config {};
  const auto session = stream::session::alloc(config, launch_session);

  ASSERT_TRUE(nvhttp::set_client_enabled(client.uuid, false));
  EXPECT_FALSE(rtsp_stream::test_support::insert_session(session));
  EXPECT_EQ(rtsp_stream::session_count(), 0);

  ASSERT_TRUE(nvhttp::set_client_enabled(client.uuid, true));
  ASSERT_TRUE(rtsp_stream::test_support::insert_session(session));
  EXPECT_EQ(rtsp_stream::session_count(), 1);
  rtsp_stream::test_support::remove_session(session);
  EXPECT_EQ(rtsp_stream::session_count(), 0);
}

/**
 * @brief A launch raised while another is pending is refused, releasing its direct USB video channel.
 */
TEST(RtspLaunchRaiseTest, SecondLaunchIsRefusedWhilePending) {
  auto first = std::make_shared<rtsp_stream::launch_session_t>();
  first->id = 201;
  ASSERT_TRUE(rtsp_stream::launch_session_raise(first));
  const auto cleanup = util::fail_guard([&first]() {
    rtsp_stream::launch_session_clear(first->id);
  });
  EXPECT_TRUE(rtsp_stream::launch_pending());

  auto second = std::make_shared<rtsp_stream::launch_session_t>();
  second->id = 202;
#ifdef __linux__
  second->direct_usb_video = std::make_shared<usb_stream_tunnel::video_channel>();
#endif
  EXPECT_FALSE(rtsp_stream::launch_session_raise(second));
  EXPECT_EQ(rtsp_stream::test_support::pending_launch(), first);
#ifdef __linux__
  EXPECT_FALSE(second->direct_usb_video->active()) << "A refused launch releases its direct USB video channel";
#endif

  rtsp_stream::launch_session_clear(first->id);
  EXPECT_FALSE(rtsp_stream::launch_pending());
}

/**
 * @brief A launch that the check accepts replaces the pending launch, whose timer then leaves the new launch pending.
 */
TEST(RtspLaunchRaiseTest, ReplaceablePendingLaunchIsReplaced) {
  auto first = std::make_shared<rtsp_stream::launch_session_t>();
  first->id = 211;
#ifdef __linux__
  first->direct_usb_video = std::make_shared<usb_stream_tunnel::video_channel>();
#endif
  ASSERT_TRUE(rtsp_stream::launch_session_raise(first));
  auto second = std::make_shared<rtsp_stream::launch_session_t>();
  second->id = 212;
  const auto cleanup = util::fail_guard([]() {
    if (const auto pending = rtsp_stream::test_support::pending_launch()) {
      rtsp_stream::launch_session_clear(pending->id);
    }
  });

  EXPECT_FALSE(rtsp_stream::launch_pending([](const rtsp_stream::launch_session_t &pending) {
    return pending.id == 211;
  }))
    << "A replaceable launch must not block";
  EXPECT_TRUE(rtsp_stream::launch_pending([](const rtsp_stream::launch_session_t &) {
    return false;
  }));
  EXPECT_TRUE(rtsp_stream::launch_session_raise(second, [](const rtsp_stream::launch_session_t &pending) {
    return pending.id == 211;
  }));
  EXPECT_EQ(rtsp_stream::test_support::pending_launch(), second);
#ifdef __linux__
  EXPECT_FALSE(first->direct_usb_video->active()) << "A replaced launch releases its direct USB video channel";
#endif

  // A timer completion queued for the replaced launch must not discard the new one.
  rtsp_stream::test_support::expire_launch(first);
  EXPECT_EQ(rtsp_stream::test_support::pending_launch(), second);
}

/**
 * @brief Terminating every session also discards the pending launch and releases its direct USB video channel.
 */
TEST(RtspLaunchRaiseTest, TerminateSessionsDiscardsPendingLaunch) {
  auto pending = std::make_shared<rtsp_stream::launch_session_t>();
  pending->id = 221;
#ifdef __linux__
  pending->direct_usb_video = std::make_shared<usb_stream_tunnel::video_channel>();
#endif
  ASSERT_TRUE(rtsp_stream::launch_session_raise(pending));
  const auto cleanup = util::fail_guard([&pending]() {
    rtsp_stream::launch_session_clear(pending->id);
  });

  rtsp_stream::terminate_sessions();
  EXPECT_EQ(rtsp_stream::test_support::pending_launch(), nullptr);
#ifdef __linux__
  EXPECT_FALSE(pending->direct_usb_video->active()) << "A discarded launch releases its direct USB video channel";
#endif

  rtsp_stream::terminate_sessions();
  EXPECT_EQ(rtsp_stream::test_support::pending_launch(), nullptr) << "Terminating with no pending launch discards nothing";
}

/**
 * @brief A launch timer completion discards only the launch session it was armed for.
 */
TEST(RtspLaunchTimerTest, ExpiryDiscardsOnlyTheSessionItWasArmedFor) {
  auto cleared = std::make_shared<rtsp_stream::launch_session_t>();
  cleared->id = 101;
  rtsp_stream::launch_session_raise(cleared);
  ASSERT_EQ(rtsp_stream::test_support::pending_launch(), cleared);
  rtsp_stream::launch_session_clear(cleared->id);
  ASSERT_EQ(rtsp_stream::test_support::pending_launch(), nullptr);

  auto next = std::make_shared<rtsp_stream::launch_session_t>();
  next->id = 102;
  rtsp_stream::launch_session_raise(next);
  const auto cleanup = util::fail_guard([&next]() {
    rtsp_stream::launch_session_clear(next->id);
  });

  // The cleared session's timer completed before its cancellation could take effect.
  rtsp_stream::test_support::expire_launch(cleared);
  EXPECT_EQ(rtsp_stream::test_support::pending_launch(), next);
  rtsp_stream::test_support::expire_launch(std::weak_ptr<rtsp_stream::launch_session_t> {});
  EXPECT_EQ(rtsp_stream::test_support::pending_launch(), next);
  rtsp_stream::test_support::expire_launch(next, true);
  EXPECT_EQ(rtsp_stream::test_support::pending_launch(), next);

#ifdef __linux__
  next->direct_usb_video = std::make_shared<usb_stream_tunnel::video_channel>();
#endif
  rtsp_stream::test_support::expire_launch(next);
  EXPECT_EQ(rtsp_stream::test_support::pending_launch(), nullptr);
#ifdef __linux__
  EXPECT_FALSE(next->direct_usb_video->active()) << "An expired launch releases its direct USB video channel";
#endif
}

/**
 * @brief Launches raised on one thread and cleared on another leave no launch pending.
 *
 * GameStream raises launches on its HTTPS thread while stream control threads clear them; a ThreadSanitizer build
 * checks that the launch timer is not used from both at once. After arming the timer, the raiser waits on a relaxed
 * counter rather than polling the launch event, so, like the HTTPS thread, it releases no lock that would order its
 * timer use before the clearer's cancel. In builds without ThreadSanitizer this only checks the launch bookkeeping.
 */
TEST(RtspLaunchTimerTest, RaiseAndClearFromSeparateThreads) {
  constexpr uint32_t launches = 200;
  std::atomic_uint32_t cleared {0};
  std::jthread raiser {[&cleared]() {
    for (uint32_t id = 1; id <= launches; ++id) {
      auto launch_session = std::make_shared<rtsp_stream::launch_session_t>();
      launch_session->id = 1000 + id;
      rtsp_stream::launch_session_raise(std::move(launch_session));
      while (cleared.load(std::memory_order_relaxed) < id) {
        std::this_thread::yield();
      }
      while (rtsp_stream::test_support::pending_launch()) {
        std::this_thread::yield();
      }
    }
  }};
  std::jthread clearer {[&cleared]() {
    for (uint32_t count = 0; count < launches;) {
      if (const auto pending = rtsp_stream::test_support::pending_launch()) {
        rtsp_stream::launch_session_clear(pending->id);
        cleared.store(++count, std::memory_order_relaxed);
      } else {
        std::this_thread::yield();
      }
    }
  }};
  raiser.join();
  clearer.join();

  EXPECT_EQ(rtsp_stream::test_support::pending_launch(), nullptr);
}

/**
 * @brief The Moonlight compatibility header can be included first before using the C RTSP parser.
 */
TEST(RtspHeaderTest, MoonlightCompatibilityHeaderCanPrecedeRtspParser) {
  char request[] = "OPTIONS rtsp://localhost RTSP/1.0\r\nCSeq: 42\r\n\r\n";
  RTSP_MESSAGE message {};
  ASSERT_EQ(parseRtspMessage(&message, request, sizeof(request) - 1), RTSP_ERROR_SUCCESS);
  const auto cleanup = util::fail_guard([&message]() {
    freeMessage(&message);
  });

  EXPECT_EQ(message.type, TYPE_REQUEST);
  EXPECT_EQ(message.sequenceNumber, 42);
  EXPECT_STREQ(message.message.request.command, "OPTIONS");
}

/**
 * @brief Const RTSP wire headers decode network-order lengths independently of encryption flags.
 */
TEST(RtspHeaderTest, ConstAccessorsPreserveTheSerializedHeader) {
  using rtsp_stream::encrypted_rtsp_header_t;
  for (const auto length : {0U, 1U, 0x7fffffffU}) {
    for (const bool encrypted : {false, true}) {
      const auto flags = encrypted ? encrypted_rtsp_header_t::ENCRYPTED_MESSAGE_TYPE_BIT : 0U;
      const encrypted_rtsp_header_t header {util::endian::big(length | flags), 0, {}};
      EXPECT_EQ(header.payload_length(), length);
      EXPECT_EQ(header.is_encrypted(), encrypted);
      EXPECT_EQ(header.typeAndLength, util::endian::big(length | flags));
    }
  }
}

namespace rtsp_stream {
  class rtsp_server_t;

  /**
   * @brief Release a parsed RTSP message and its allocation.
   * @param message Message to release.
   */
  void free_msg(PRTSP_MESSAGE message);

  /**
   * @brief Owning RTSP message type used by the dispatcher.
   */
  using msg_t = util::safe_ptr<RTSP_MESSAGE, &free_msg>;

  /**
   * @brief Respond to OPTIONS through the common dispatcher signature.
   * @param sock Connected client socket.
   * @param session Launch session.
   * @param req Request to handle.
   */
  void cmd_option(rtsp_server_t *, boost::asio::ip::tcp::socket &sock, launch_session_t &session, msg_t &&req);

  /**
   * @brief Respond to DESCRIBE through the common dispatcher signature.
   * @param sock Connected client socket.
   * @param session Launch session.
   * @param req Request to handle.
   */
  void cmd_describe(rtsp_server_t *, boost::asio::ip::tcp::socket &sock, launch_session_t &session, msg_t &&req);

  /**
   * @brief Validate ANNOUNCE input before creating a stream.
   *
   * @param server RTSP server, unused when validation rejects the request.
   * @param sock Connected client socket.
   * @param session Launch session.
   * @param req Parsed ANNOUNCE request.
   */
  void cmd_announce(rtsp_server_t *server, boost::asio::ip::tcp::socket &sock, launch_session_t &session, msg_t &&req);

  /**
   * @brief Respond to PLAY through the common dispatcher signature.
   * @param sock Connected client socket.
   * @param session Launch session.
   * @param req Request to handle.
   */
  void cmd_play(rtsp_server_t *, boost::asio::ip::tcp::socket &sock, launch_session_t &session, msg_t &&req);

  /**
   * @brief Send an RTSP 200 OK ANNOUNCE response with negotiated transport headers.
   * @param sock Connected client socket.
   * @param session Launch session.
   * @param seqn RTSP sequence number.
   */
  void respond_announce_ok(boost::asio::ip::tcp::socket &sock, launch_session_t &session, int seqn);
}  // namespace rtsp_stream

/**
 * @brief All three handlers respond with the request's sequence even without a server instance.
 */
TEST(RtspResponseTest, CommonDispatcherPreservesResponsesWithoutServerContext) {
  using boost::asio::ip::tcp;
  const std::array handlers {
    &rtsp_stream::cmd_option,
    &rtsp_stream::cmd_describe,
    &rtsp_stream::cmd_play,
  };

  for (const auto handler : handlers) {
    boost::asio::io_context io;
    tcp::acceptor acceptor {io, {boost::asio::ip::address_v4::loopback(), 0}};
    tcp::socket client {io};
    client.connect(acceptor.local_endpoint());
    auto server_socket = acceptor.accept();

    rtsp_stream::launch_session_t session {};
    rtsp_stream::msg_t request {new RTSP_MESSAGE {}};
    request->sequenceNumber = 42;
    handler(nullptr, server_socket, session, std::move(request));
    server_socket.shutdown(tcp::socket::shutdown_send);

    std::string response;
    boost::system::error_code read_error;
    boost::asio::read(client, boost::asio::dynamic_buffer(response), read_error);
    ASSERT_EQ(read_error, boost::asio::error::eof);
    EXPECT_TRUE(response.starts_with("RTSP/1.0 200 OK\r\n"));
    EXPECT_NE(response.find("CSeq: 42\r\n"), std::string::npos);

    if (handler == &rtsp_stream::cmd_describe) {
      EXPECT_NE(response.find("a=x-ss-general.featureFlags:"), std::string::npos);
      EXPECT_NE(response.find("a=x-ss-general.encryptionSupported:"), std::string::npos);
      EXPECT_NE(response.find("a=fmtp:97 surround-params="), std::string::npos);
    } else {
      EXPECT_TRUE(response.ends_with("\r\n\r\n"));
    }
  }
}

namespace {
  /**
   * @brief Run DESCRIBE against a loopback socket.
   * @return Full RTSP response text.
   */
  std::string describe_response() {
    using boost::asio::ip::tcp;

    boost::asio::io_context io;
    tcp::acceptor acceptor {io, {boost::asio::ip::address_v4::loopback(), 0}};
    tcp::socket client {io};
    client.connect(acceptor.local_endpoint());
    auto server_socket = acceptor.accept();

    rtsp_stream::launch_session_t session {};
    rtsp_stream::msg_t request {new RTSP_MESSAGE {}};
    rtsp_stream::cmd_describe(nullptr, server_socket, session, std::move(request));
    server_socket.shutdown(tcp::socket::shutdown_send);

    std::string response;
    boost::system::error_code read_error;
    boost::asio::read(client, boost::asio::dynamic_buffer(response), read_error);
    EXPECT_EQ(read_error, boost::asio::error::eof);
    return response;
  }
}  // namespace

/**
 * @brief Pen barrel roll is advertised only when native pen input can forward it.
 */
TEST(RtspDescribeTest, AdvertisesPenBarrelRollOnlyWithNativePenInput) {
  const auto original_input = config::input;
  const auto advertised = [] {
    return describe_response().find("a=x-ss-general.penBarrelRoll:1") != std::string::npos;
  };

  // Serve clients from a fake runtime, which reports pen tablets with twist like Linux uinput.
  auto platform_input = platf::input();
  ASSERT_TRUE(platform_input);
  platf::virtualhid::get_input_context(platform_input) = platf::virtualhid::input_context_t {lvh::BackendKind::fake};
  input::testing::set_platform_input(std::move(platform_input));

  config::input.mouse = true;
  config::input.native_pen_touch = true;
  EXPECT_TRUE(advertised());

  config::input.native_pen_touch = false;
  EXPECT_FALSE(advertised());

  config::input.native_pen_touch = true;
  config::input.mouse = false;
  EXPECT_FALSE(advertised());

  // Without platform input there is no pen device to forward roll to.
  config::input.mouse = true;
  input::testing::set_platform_input({});
  EXPECT_FALSE(advertised());

  config::input = original_input;
}

/**
 * @brief Surround mappings compensate for the client swap over the channels of each layout, so every
 * speaker lands on its own position once the client applies its rotation.
 */
TEST(RtspDescribeTest, SurroundParamsCompensateClientRotationForEveryStreamConfig) {
  using boost::asio::ip::tcp;

  boost::asio::io_context io;
  tcp::acceptor acceptor {io, {boost::asio::ip::address_v4::loopback(), 0}};
  tcp::socket client {io};
  client.connect(acceptor.local_endpoint());
  auto server_socket = acceptor.accept();

  rtsp_stream::launch_session_t session {};
  rtsp_stream::msg_t request {new RTSP_MESSAGE {}};
  rtsp_stream::cmd_describe(nullptr, server_socket, session, std::move(request));
  server_socket.shutdown(tcp::socket::shutdown_send);

  std::string response;
  boost::system::error_code read_error;
  boost::asio::read(client, boost::asio::dynamic_buffer(response), read_error);
  ASSERT_EQ(read_error, boost::asio::error::eof);

  const std::string params_prefix = "a=fmtp:97 surround-params=";
  std::vector<std::string> advertised;
  for (auto start = response.find(params_prefix); start != std::string::npos;
       start = response.find(params_prefix, start + params_prefix.size())) {
    const auto end = response.find('\n', start);
    advertised.push_back(response.substr(start + params_prefix.size(), end - start - params_prefix.size()));
  }

  // moonlight-common-c moves the last speaker of a surround layout to index 3 and shifts the rest up,
  // so the compensation must cover the channels of the layout being advertised rather than a fixed range.
  const std::vector<std::pair<int, std::string>> expected {
    {audio::STEREO, "21101"},
    {audio::HIGH_STEREO, "21101"},
    {audio::SURROUND51, "642012453"},
    {audio::HIGH_SURROUND51, "660012345"},
    {audio::SURROUND71, "85301245673"},
    {audio::HIGH_SURROUND71, "88001234567"},
  };

  ASSERT_EQ(advertised.size(), expected.size());
  for (std::size_t x = 0; x < expected.size(); ++x) {
    EXPECT_EQ(advertised[x], expected[x].second) << "stream config " << expected[x].first;
  }
}

/**
 * @brief Reject invalid H.263+ resolutions before negotiating stream encryption.
 */
TEST(RtspAnnounceTest, ValidatesH263PlusDimensionsAfterApplyingResolutionCap) {
  using boost::asio::ip::tcp;

  // An enabled client makes the mandatory encryption gate the only source of a 403.
  scoped_paired_client_t paired_client;

  auto &h263p = video::probed_codec_modes().h263p;
  auto &lan_encryption = config::stream.lan_encryption_mode;
  auto &max_width = config::video.max_stream_width;
  auto &max_height = config::video.max_stream_height;
  auto restore = util::fail_guard([old_h263p = h263p, old_encryption = lan_encryption, old_width = max_width, old_height = max_height] {
    video::probed_codec_modes().h263p = old_h263p;
    config::stream.lan_encryption_mode = old_encryption;
    config::video.max_stream_width = old_width;
    config::video.max_stream_height = old_height;
  });
  h263p = 2;
  // Valid resolutions reach the encryption gate without starting a stream.
  lan_encryption = config::ENCRYPTION_MODE_MANDATORY;

  /**
   * @brief One ANNOUNCE request and the expected validation response.
   */
  struct announce_case_t {
    int format;  ///< Requested video codec.
    int width;  ///< Requested width in pixels.
    int height;  ///< Requested height in pixels.
    int cap_width;  ///< Maximum width in pixels, or zero to disable capping.
    int cap_height;  ///< Maximum height in pixels, or zero to disable capping.
    int status;  ///< Expected RTSP status code.
  };

  const std::array cases {
    announce_case_t {video::format_h263p, 640, 480, 0, 0, 403},
    announce_case_t {video::format_h263p, 1366, 768, 0, 0, 400},
    announce_case_t {video::format_h263p, 640, 478, 0, 0, 400},
    announce_case_t {video::format_h263p, 0, 480, 0, 0, 400},
    announce_case_t {video::format_h263p, 640, -4, 0, 0, 400},
    announce_case_t {video::format_h263p, 1920, 1080, 1366, 800, 400},
    announce_case_t {video::format_h263p, 1920, 1080, 1280, 720, 403},
    announce_case_t {video::format_h264, 1366, 768, 0, 0, 403},
  };

  for (const auto &test_case : cases) {
    SCOPED_TRACE(std::format("{}x{} (cap {}x{}, codec {})", test_case.width, test_case.height, test_case.cap_width, test_case.cap_height, test_case.format));
    max_width = test_case.cap_width;
    max_height = test_case.cap_height;

    const auto sdp = std::format(
      "a=x-nv-audio.surround.numChannels:2\r\n"
      "a=x-nv-audio.surround.channelMask:3\r\n"
      "a=x-nv-audio.surround.AudioQuality:0\r\n"
      "a=x-nv-video[0].packetSize:1024\r\n"
      "a=x-nv-video[0].clientViewportWd:{}\r\n"
      "a=x-nv-video[0].clientViewportHt:{}\r\n"
      "a=x-nv-video[0].maxFPS:60\r\n"
      "a=x-nv-vqos[0].bw.maximumBitrateKbps:3000\r\n"
      "a=x-nv-video[0].videoEncoderSlicesPerFrame:1\r\n"
      "a=x-nv-video[0].maxNumReferenceFrames:1\r\n"
      "a=x-nv-vqos[0].bitStreamFormat:{}\r\n",
      test_case.width,
      test_case.height,
      test_case.format
    );
    auto message = std::format("ANNOUNCE rtsp://localhost RTSP/1.0\r\nCSeq: 42\r\nContent-Length: {}\r\n\r\n{}", sdp.size(), sdp);
    rtsp_stream::msg_t request {new RTSP_MESSAGE {}};
    ASSERT_EQ(parseRtspMessage(request.get(), message.data(), message.size()), RTSP_ERROR_SUCCESS);

    boost::asio::io_context io;
    tcp::acceptor acceptor {io, {boost::asio::ip::address_v4::loopback(), 0}};
    tcp::socket client {io};
    client.connect(acceptor.local_endpoint());
    auto server_socket = acceptor.accept();
    rtsp_stream::launch_session_t session {};
    session.client_cert = paired_client.credentials.x509;
    rtsp_stream::cmd_announce(nullptr, server_socket, session, std::move(request));
    server_socket.shutdown(tcp::socket::shutdown_send);

    std::string response;
    boost::system::error_code read_error;
    boost::asio::read(client, boost::asio::dynamic_buffer(response), read_error);
    ASSERT_EQ(read_error, boost::asio::error::eof);
    EXPECT_TRUE(response.starts_with(std::format("RTSP/1.0 {} ", test_case.status))) << response;
  }
}

#ifdef __linux__
namespace {
  /**
   * @brief Send one ANNOUNCE for a 1080p60 stream through `cmd_announce` and return the raw response.
   *
   * @param session Launch session the RTSP connection belongs to.
   * @param extra_sdp SDP lines appended to the stream description.
   * @param packet_size Requested `x-nv-video[0].packetSize`.
   * @return Response text written to the client.
   */
  std::string announce(rtsp_stream::launch_session_t &session, const std::string &extra_sdp, int packet_size = 1392) {
    using boost::asio::ip::tcp;

    const auto sdp = std::format(
      "a=x-nv-audio.surround.numChannels:2\r\n"
      "a=x-nv-audio.surround.channelMask:3\r\n"
      "a=x-nv-audio.surround.AudioQuality:0\r\n"
      "a=x-nv-video[0].packetSize:{}\r\n"
      "a=x-nv-video[0].clientViewportWd:1920\r\n"
      "a=x-nv-video[0].clientViewportHt:1080\r\n"
      "a=x-nv-video[0].maxFPS:60\r\n"
      "a=x-nv-vqos[0].bw.maximumBitrateKbps:30000\r\n"
      "a=x-nv-video[0].videoEncoderSlicesPerFrame:1\r\n"
      "a=x-nv-video[0].maxNumReferenceFrames:1\r\n"
      "a=x-nv-vqos[0].bitStreamFormat:0\r\n{}",
      packet_size,
      extra_sdp
    );
    auto message = std::format("ANNOUNCE rtsp://localhost RTSP/1.0\r\nCSeq: 42\r\nContent-Length: {}\r\n\r\n{}", sdp.size(), sdp);
    rtsp_stream::msg_t request {new RTSP_MESSAGE {}};
    if (parseRtspMessage(request.get(), message.data(), message.size()) != RTSP_ERROR_SUCCESS) {
      return "unparsable request";
    }

    boost::asio::io_context io;
    tcp::acceptor acceptor {io, {boost::asio::ip::address_v4::loopback(), 0}};
    tcp::socket client {io};
    client.connect(acceptor.local_endpoint());
    auto server_socket = acceptor.accept();

    rtsp_stream::cmd_announce(nullptr, server_socket, session, std::move(request));
    server_socket.shutdown(tcp::socket::shutdown_send);

    std::string response;
    boost::system::error_code read_error;
    boost::asio::read(client, boost::asio::dynamic_buffer(response), read_error);
    return response;
  }

  /**
   * @brief Set USB wired streaming and the LAN encryption policy until the returned guard is destroyed.
   *
   * @param usb_enabled Value for `usb_wired_streaming_enabled`.
   * @param encryption_mode Value for `lan_encryption_mode`; loopback clients count as LAN.
   * @return Guard restoring both settings.
   */
  auto usb_announce_config(bool usb_enabled, int encryption_mode) {
    const auto old_usb_enabled = config::nvhttp.usb_wired_streaming_enabled;
    const auto old_encryption_mode = config::stream.lan_encryption_mode;
    config::nvhttp.usb_wired_streaming_enabled = usb_enabled;
    config::stream.lan_encryption_mode = encryption_mode;
    return util::fail_guard([old_usb_enabled, old_encryption_mode]() {
      config::nvhttp.usb_wired_streaming_enabled = old_usb_enabled;
      config::stream.lan_encryption_mode = old_encryption_mode;
    });
  }
}  // namespace

/**
 * @brief Validate direct USB video SDP attributes, channel state, and packet size in ANNOUNCE.
 */
TEST(RtspAnnounceTest, ValidatesDirectUsbVideoNegotiation) {
  // Valid USB requests pass validation and stop at the mandatory encryption gate without starting a stream.
  auto restore = usb_announce_config(true, config::ENCRYPTION_MODE_MANDATORY);
  // An enabled client makes that gate the only source of a 403.
  scoped_paired_client_t client;

  /**
   * @brief One direct USB video ANNOUNCE validation scenario.
   */
  struct usb_announce_case_t {
    bool has_channel;  ///< Whether the launch session holds a direct USB video channel.
    bool close_channel;  ///< Whether the direct USB video channel has been closed before ANNOUNCE.
    std::string extra_sdp;  ///< Additional SDP lines for `x-ml-video.usbStreamVersion`.
    int packet_size;  ///< Requested `x-nv-video[0].packetSize`.
    int expected_status;  ///< Expected RTSP response status code.
  };

  const std::array cases {
    usb_announce_case_t {true, false, "a=x-ml-video.usbStreamVersion:1 \r\n", 1392, 403},
    usb_announce_case_t {true, false, "", 1392, 461},
    usb_announce_case_t {false, false, "a=x-ml-video.usbStreamVersion:1 \r\n", 1392, 461},
    usb_announce_case_t {true, false, "a=x-ml-video.usbStreamVersion:2 \r\n", 1392, 461},
    usb_announce_case_t {true, true, "a=x-ml-video.usbStreamVersion:1 \r\n", 1392, 461},
    usb_announce_case_t {true, false, "a=x-ml-video.usbStreamVersion:1 \r\na=x-ml-video.usbStreamVersion:1 \r\n", 1392, 400},
    usb_announce_case_t {true, false, "a=x-ml-video.usbStreamVersion:1 \r\n", 512, 461},
    usb_announce_case_t {true, false, "a=x-ml-video.usbStreamVersion:1 \r\n", 65200, 461},
    // A property-only attribute has no value; it must reach the encryption gate like any request.
    usb_announce_case_t {false, false, "a=recvonly\r\n", 1392, 403},
  };

  for (std::size_t idx = 0; idx < cases.size(); ++idx) {
    const auto &tc = cases[idx];
    SCOPED_TRACE(std::format("case {} (packetSize={}, expected={})", idx, tc.packet_size, tc.expected_status));

    rtsp_stream::launch_session_t session {};
    session.client_cert = client.credentials.x509;
    if (tc.has_channel) {
      session.direct_usb_video = std::make_shared<usb_stream_tunnel::video_channel>();
      if (tc.close_channel) {
        session.direct_usb_video->close();
      }
    }

    const auto response = announce(session, tc.extra_sdp, tc.packet_size);
    EXPECT_TRUE(response.starts_with(std::format("RTSP/1.0 {} ", tc.expected_status))) << response;
  }
}

/**
 * @brief Verify ANNOUNCE ignores USB transport attributes while USB wired streaming is disabled.
 */
TEST(RtspAnnounceTest, IgnoresUsbAttributesWhenUsbStreamingDisabled) {
  auto restore = usb_announce_config(false, config::ENCRYPTION_MODE_MANDATORY);
  // An enabled client makes the encryption gate the only source of a 403.
  scoped_paired_client_t client;

  for (const std::string extra_sdp : {"a=x-ml-video.usbStreamVersion:1 \r\n", "a=x-ml-video.usbStreamVersion:1 \r\na=x-ml-video.usbStreamVersion:1 \r\n"}) {
    SCOPED_TRACE(extra_sdp);
    rtsp_stream::launch_session_t session {};
    session.client_cert = client.credentials.x509;
    // Like any other request, it reaches the encryption gate.
    const auto response = announce(session, extra_sdp);
    EXPECT_TRUE(response.starts_with("RTSP/1.0 403 ")) << response;
  }
}

/**
 * @brief Verify only an ANNOUNCE that passes every check reserves a direct USB video channel, and only once.
 */
TEST(RtspAnnounceTest, ReservesDirectUsbVideoChannelOnce) {
  scoped_paired_client_t client;
  rtsp_stream::launch_session_t session {};
  session.client_cert = client.credentials.x509;
  session.direct_usb_video = std::make_shared<usb_stream_tunnel::video_channel>();

  {
    // Refused at the encryption gate: the channel stays free for a corrected request.
    auto restore = usb_announce_config(true, config::ENCRYPTION_MODE_MANDATORY);
    const auto response = announce(session, "a=x-ml-video.usbStreamVersion:1 \r\n");
    EXPECT_TRUE(response.starts_with("RTSP/1.0 403 ")) << response;
    EXPECT_FALSE(session.direct_usb_video->streaming.load());
  }
  {
    // A stream already holds the channel, so another ANNOUNCE is refused before any stream starts.
    auto restore = usb_announce_config(true, config::ENCRYPTION_MODE_NEVER);
    session.direct_usb_video->streaming = true;
    const auto response = announce(session, "a=x-ml-video.usbStreamVersion:1 \r\n");
    EXPECT_TRUE(response.starts_with("RTSP/1.0 461 ")) << response;
  }
}

/**
 * @brief ANNOUNCE refuses a launch session whose client was disabled after the launch was raised.
 */
TEST(RtspAnnounceTest, RefusesClientDisabledAfterLaunch) {
  scoped_paired_client_t client;
  ASSERT_FALSE(client.uuid.empty());
  rtsp_stream::launch_session_t session {};
  session.client_cert = client.credentials.x509;
  // A busy USB channel stops a request that passes the client check before any stream starts.
  session.direct_usb_video = std::make_shared<usb_stream_tunnel::video_channel>();
  session.direct_usb_video->streaming = true;
  auto restore = usb_announce_config(true, config::ENCRYPTION_MODE_NEVER);

  const auto enabled = announce(session, "a=x-ml-video.usbStreamVersion:1 \r\n");
  EXPECT_TRUE(enabled.starts_with("RTSP/1.0 461 ")) << enabled;

  ASSERT_TRUE(nvhttp::set_client_enabled(client.uuid, false));
  const auto disabled = announce(session, "a=x-ml-video.usbStreamVersion:1 \r\n");
  EXPECT_TRUE(disabled.starts_with("RTSP/1.0 403 ")) << disabled;
}

/**
 * @brief Verify that ANNOUNCE 200 OK includes `X-SS-USB-Video-Version: 1` if and only if direct USB video is active.
 */
TEST(RtspAnnounceTest, AttachesUsbVideoVersionHeaderOnlyWhenDirectUsbActive) {
  using boost::asio::ip::tcp;

  for (const bool direct_usb : {true, false}) {
    SCOPED_TRACE(direct_usb ? "direct_usb=true" : "direct_usb=false");
    boost::asio::io_context io;
    tcp::acceptor acceptor {io, {boost::asio::ip::address_v4::loopback(), 0}};
    tcp::socket client {io};
    client.connect(acceptor.local_endpoint());
    auto server_socket = acceptor.accept();

    rtsp_stream::launch_session_t session {};
    if (direct_usb) {
      session.direct_usb_video = std::make_shared<usb_stream_tunnel::video_channel>();
    }
    const int seqn = direct_usb ? 7 : 8;
    rtsp_stream::respond_announce_ok(server_socket, session, seqn);
    server_socket.shutdown(tcp::socket::shutdown_send);

    std::string response;
    boost::system::error_code read_error;
    boost::asio::read(client, boost::asio::dynamic_buffer(response), read_error);
    ASSERT_EQ(read_error, boost::asio::error::eof);

    RTSP_MESSAGE parsed {};
    ASSERT_EQ(parseRtspMessage(&parsed, response.data(), static_cast<int>(response.size())), RTSP_ERROR_SUCCESS);
    auto cleanup = util::fail_guard([&parsed]() {
      freeMessage(&parsed);
    });

    EXPECT_EQ(parsed.type, TYPE_RESPONSE);
    EXPECT_EQ(parsed.message.response.statusCode, 200);
    EXPECT_EQ(parsed.sequenceNumber, seqn);
    const char *version = getOptionContent(parsed.options, const_cast<char *>("X-SS-USB-Video-Version"));
    if (direct_usb) {
      ASSERT_NE(version, nullptr);
      EXPECT_STREQ(version, "1");
    } else {
      EXPECT_EQ(version, nullptr);
    }
  }
}
#endif
