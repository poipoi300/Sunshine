/**
 * @file src/usb_stream_tunnel.cpp
 * @brief Definitions for the VoidLink USB wired streaming tunnel over Linux usbmuxd.
 * @details Ported from AlkaidLab/foundation-sunshine and adapted for Linux usbmuxd Unix domain sockets.
 */

// standard includes
#include <algorithm>
#include <atomic>
#include <charconv>
#include <chrono>
#include <cstdint>
#include <memory>
#include <optional>
#include <set>
#include <sstream>
#include <stdexcept>
#include <string>
#include <string_view>
#include <thread>
#include <unordered_map>
#include <utility>

// lib includes
#include <arpa/inet.h>
#include <boost/asio.hpp>
#include <boost/property_tree/ptree.hpp>
#include <boost/property_tree/xml_parser.hpp>
#include <nlohmann/json.hpp>

// local includes
#include "logging.h"
#include "usb_stream_tunnel.h"

namespace usb_stream_tunnel {
  namespace {
    namespace asio = boost::asio;
    namespace pt = boost::property_tree;
    using asio::ip::tcp;
    using asio::ip::udp;
    using boost::system::error_code;
    using mux_protocol = asio::local::stream_protocol;
    using mux_socket = mux_protocol::socket;
    using namespace std::chrono_literals;
    using namespace std::literals;

    constexpr std::size_t max_datagram = 65507;
    constexpr std::size_t max_channels = 32;
    constexpr std::size_t max_devices = 8;
    constexpr unsigned legacy_video_service = 3;
    constexpr unsigned mic_service = 6;
    constexpr unsigned direct_video_service = 7;
    constexpr std::size_t max_video_queue = 8 * 1024 * 1024;
    constexpr std::size_t mux_header_size = 16;
    constexpr std::size_t max_mux_message_size = 256 * 1024;
    constexpr std::uint32_t mux_version_plist = 1;
    constexpr std::uint32_t mux_type_result = 1;
    constexpr std::uint32_t mux_type_plist = 8;
    constexpr auto management_transfer_timeout = 3s;
    constexpr auto video_transfer_stall_timeout = 120s;
    constexpr auto device_retry_interval = 2s;
    constexpr auto video_offer_lifetime = 120s;

    /**
     * @brief Direct-video channel published under a launch token until claimed or expired.
     */
    struct video_offer_t {
      std::weak_ptr<video_channel> channel;  ///< Channel the token claims.
      std::chrono::steady_clock::time_point expires;  ///< After this the token cannot be claimed.
    };

    std::mutex video_offers_mutex;
    std::unordered_map<std::string, video_offer_t> video_offers;

    /**
     * @brief Check whether an Asio error code indicates a non-blocking retryable condition.
     * @param error Error code returned from a non-blocking socket operation.
     * @return `true` for `would_block` or `try_again`.
     */
    bool would_block(const error_code &error) {
      return error == asio::error::would_block || error == asio::error::try_again;
    }

    /**
     * @brief Check whether a connected UDP socket reported a transient ICMP port-unreachable error.
     * @details That datagram is lost, but the relay stays up while waiting for the local service to bind.
     * @param error Error code returned from a connected UDP send or receive.
     * @return `true` for `connection_refused` or `connection_reset`.
     */
    bool udp_target_unreachable(const error_code &error) {
      return error == asio::error::connection_refused || error == asio::error::connection_reset;
    }

    /**
     * @brief Read or write an exact byte count on a non-blocking usbmuxd socket with stall detection.
     * @param socket Connected usbmuxd stream socket.
     * @param bytes Buffer to read into or write from.
     * @param size Exact number of bytes to transfer.
     * @param writing `true` to write `bytes`; `false` to read into `bytes`.
     * @param stop Stop token checked between non-blocking attempts.
     * @param video Optional direct-video channel whose activity and longer stall budget apply.
     */
    void transfer(mux_socket &socket, char *bytes, std::size_t size, bool writing, std::stop_token stop, const video_channel *video = nullptr) {
      const auto timeout = video ? video_transfer_stall_timeout : management_transfer_timeout;
      auto deadline = std::chrono::steady_clock::now() + timeout;
      while (size) {
        if (stop.stop_requested() || (video && !video->active()) || std::chrono::steady_clock::now() >= deadline) {
          throw std::runtime_error("USB transfer stalled");
        }
        error_code error;
        const auto count = writing ? socket.write_some(asio::buffer(bytes, size), error) : socket.read_some(asio::buffer(bytes, size), error);
        if (would_block(error)) {
          std::this_thread::sleep_for(5ms);
          continue;
        }
        if (error || !count) {
          throw std::runtime_error("USB connection closed");
        }
        bytes += count;
        size -= count;
        deadline = std::chrono::steady_clock::now() + timeout;
      }
    }

    /**
     * @brief Decode a 32-bit little-endian integer from four wire bytes.
     * @param bytes Pointer to at least four bytes.
     * @return Decoded unsigned 32-bit value.
     */
    std::uint32_t get_u32(const char *bytes) {
      std::uint32_t value = 0;
      for (unsigned i = 0; i < 4; ++i) {
        value |= std::uint32_t(static_cast<unsigned char>(bytes[i])) << (8 * i);
      }
      return value;
    }

    /**
     * @brief Encode a 32-bit little-endian integer into a header buffer.
     * @param header Destination 16-byte usbmuxd header buffer.
     * @param offset Byte offset within `header`.
     * @param value Value to encode.
     */
    void put_u32(std::array<char, mux_header_size> &header, unsigned offset, std::uint32_t value) {
      for (unsigned i = 0; i < 4; ++i) {
        header[offset + i] = static_cast<char>(value >> (8 * i));
      }
    }

    /**
     * @brief Look up a key's value node inside a parsed XML plist `<dict>`.
     * @param dict Property tree representing the plist `<dict>` element.
     * @param name Key name to search for.
     * @return Pointer to the value child tree, or `nullptr` if absent.
     */
    const pt::ptree *plist_value(const pt::ptree &dict, std::string_view name) {
      for (auto it = dict.begin(); it != dict.end(); ++it) {
        if (it->first == "key" && it->second.data() == name) {
          ++it;
          return it == dict.end() ? nullptr : &it->second;
        }
      }
      return nullptr;
    }

    /**
     * @brief Parse an XML plist payload and return its top-level `<dict>`.
     * @param body Raw XML plist text.
     * @return Parsed `<dict>` property tree.
     */
    pt::ptree parse_plist_dict(const std::string &body) {
      std::istringstream input {body};
      pt::ptree response;
      pt::read_xml(input, response, pt::xml_parser::trim_whitespace);
      return response.get_child("plist.dict");
    }

    /**
     * @brief Connect a socket without blocking past a stop request or the management transfer timeout.
     * @details A blocking connect to a listener with a full accept backlog never returns,
     *          and a detach that joins the worker would block with it.
     * @tparam Socket Boost.Asio stream socket type.
     * @param io Asio I/O context owning `socket`, with no other pending work.
     * @param socket Socket to connect.
     * @param endpoint Endpoint to connect to.
     * @param stop Stop token that aborts the connect.
     */
    template<typename Socket>
    void connect_socket(asio::io_context &io, Socket &socket, const typename Socket::endpoint_type &endpoint, std::stop_token stop) {
      std::optional<error_code> result;
      socket.async_connect(endpoint, [&result](error_code error) {
        result = error;
      });
      {
        std::stop_callback abort {stop, [&io, &socket]() {
                                    asio::post(io, [&socket]() {
                                      error_code ignored;
                                      socket.close(ignored);
                                    });
                                  }};
        io.run_for(management_transfer_timeout);
      }
      if (!result) {
        error_code ignored;
        socket.close(ignored);
      }
      // Run the aborted handler and any queued close now, while `socket` cannot have moved.
      io.restart();
      io.run();
      io.restart();
      if (!result || *result) {
        throw std::runtime_error("Connect failed or timed out");
      }
    }

    /**
     * @brief Open a non-blocking Unix domain socket connection to Linux `usbmuxd`.
     * @param io Asio I/O context owning the socket.
     * @param socket_path Path to the `usbmuxd` Unix domain socket.
     * @param stop Stop token that aborts the connect.
     * @return Connected non-blocking stream socket.
     */
    mux_socket open_mux(asio::io_context &io, const std::string &socket_path, std::stop_token stop) {
      mux_socket socket {io};
      connect_socket(io, socket, mux_protocol::endpoint {socket_path}, stop);
      socket.non_blocking(true);
      return socket;
    }

    /**
     * @brief Send one plist request to `usbmuxd` and read its matching tagged reply.
     * @param socket Connected usbmuxd socket.
     * @param command `MessageType` command name (e.g. `Listen` or `Connect`).
     * @param extra Additional XML `<key>`/`<value>` entries to include in the request `<dict>`.
     * @param stop Stop token checked during blocking transfers.
     * @return Parsed `<dict>` from the usbmuxd reply.
     */
    pt::ptree mux_request(mux_socket &socket, std::string_view command, const std::string &extra, std::stop_token stop) {
      std::string body =
        "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n"
        "<!DOCTYPE plist PUBLIC \"-//Apple//DTD PLIST 1.0//EN\" \"http://www.apple.com/DTDs/PropertyList-1.0.dtd\">\n"
        "<plist version=\"1.0\"><dict><key>MessageType</key><string>" +
        std::string(command) +
        "</string><key>ProgName</key><string>Sunshine</string>"
        "<key>ClientVersionString</key><string>Sunshine</string>"
        "<key>kLibUSBMuxVersion</key><integer>3</integer>" +
        extra + "</dict></plist>";
      std::array<char, mux_header_size> header {};
      put_u32(header, 0, static_cast<std::uint32_t>(header.size() + body.size()));
      put_u32(header, 4, mux_version_plist);
      put_u32(header, 8, mux_type_plist);
      put_u32(header, 12, 1);

      transfer(socket, header.data(), header.size(), true, stop);
      transfer(socket, body.data(), body.size(), true, stop);
      transfer(socket, header.data(), header.size(), false, stop);

      const auto size = get_u32(header.data());
      const auto type = get_u32(header.data() + 8);
      const auto tag = get_u32(header.data() + 12);
      if (size < header.size() || size > max_mux_message_size || tag != 1) {
        throw std::runtime_error("Invalid usbmux response");
      }

      body.resize(size - header.size());
      transfer(socket, body.data(), body.size(), false, stop);

      if (type == mux_type_result && body.size() == 4) {
        pt::ptree response;
        response.push_back({"key", pt::ptree("Number")});
        response.push_back({"integer", pt::ptree(std::to_string(get_u32(body.data())))});
        return response;
      }
      if (type != mux_type_plist) {
        throw std::runtime_error("Unexpected usbmux response type");
      }
      return parse_plist_dict(body);
    }

    /**
     * @brief Open a raw stream through `usbmuxd` to VoidLink's loopback listener on a USB device.
     * @param io Asio I/O context owning the returned socket.
     * @param socket_path Path to the `usbmuxd` Unix domain socket.
     * @param device `usbmuxd` device identifier.
     * @param stop Stop token checked during the connect handshake.
     * @return Connected socket switched to raw stream mode after `Result == 0`.
     */
    mux_socket connect_device(asio::io_context &io, const std::string &socket_path, unsigned device, std::stop_token stop) {
      auto socket = open_mux(io, socket_path, stop);
      const auto port = htons(app_port);
      const auto reply = mux_request(
        socket,
        "Connect",
        "<key>DeviceID</key><integer>" + std::to_string(device) +
          "</integer><key>PortNumber</key><integer>" + std::to_string(port) + "</integer>",
        stop
      );
      const auto *result = plist_value(reply, "Number");
      if (!result || result->get_value<int>(-1) != 0) {
        throw std::runtime_error("iPad USB tunnel listener unavailable");
      }
      return socket;
    }

    /**
     * @brief Write a VoidLink 2-byte big-endian length-prefixed JSON bootstrap header.
     * @param socket Connected raw usbmuxd stream socket.
     * @param header JSON object to serialize.
     * @param stop Stop token checked while writing.
     */
    void send_header(mux_socket &socket, const nlohmann::json &header, std::stop_token stop) {
      auto text = header.dump(-1, ' ', false, nlohmann::json::error_handler_t::replace);
      if (text.empty() || text.size() > 8192) {
        throw std::runtime_error("USB tunnel header too large");
      }
      std::array<char, 2> length {
        static_cast<char>(text.size() >> 8),
        static_cast<char>(text.size()),
      };
      transfer(socket, length.data(), length.size(), true, stop);
      transfer(socket, text.data(), text.size(), true, stop);
    }

    /**
     * @brief Coordinates shutdown of one USB-to-local relay socket pair upon EOF, error, or stop request.
     * @tparam LocalSocket Local Boost.Asio socket type (`tcp::socket` or `udp::socket`).
     */
    template<typename LocalSocket>
    class relay_lifetime {
    public:
      /**
       * @brief Bind relay socket lifetimes to `stop` via an immediate `asio::post` callback.
       * @param io Asio I/O context running the relay callbacks.
       * @param usb Usbmuxd stream socket.
       * @param local Local Sunshine service socket.
       * @param stop Stop token that closes both sockets immediately when requested.
       */
      relay_lifetime(asio::io_context &io, mux_socket &usb, LocalSocket &local, std::stop_token stop):
          io_ {io},
          usb_ {usb},
          local_ {local},
          stop_cb_ {stop, [this]() {
                      asio::post(io_, [this]() {
                        close();
                      });
                    }} {
      }

      /**
       * @brief Idempotently close both relay sockets.
       */
      void close() {
        if (closed_) {
          return;
        }
        closed_ = true;
        error_code ignored;
        usb_.close(ignored);
        local_.close(ignored);
      }

    private:
      asio::io_context &io_;
      mux_socket &usb_;
      LocalSocket &local_;
      bool closed_ = false;
      std::stop_callback<std::function<void()>> stop_cb_;
    };

    /**
     * @brief Pump bytes in one direction between two Boost.Asio stream sockets with half-close support.
     * @tparam Source Source stream socket type.
     * @tparam Target Destination stream socket type.
     * @param source Socket to read from.
     * @param target Socket to write to.
     * @param buffer Scratch transfer buffer owned by the caller for the relay lifetime.
     * @param ended Count of directions that have observed EOF.
     * @param lifetime Shared relay lifetime controller.
     */
    template<typename Source, typename Target>
    void pump_stream(
      Source &source,
      Target &target,
      std::array<char, 64 * 1024> &buffer,
      unsigned &ended,
      relay_lifetime<tcp::socket> &lifetime
    ) {
      source.async_read_some(asio::buffer(buffer), [&source, &target, &buffer, &ended, &lifetime](error_code error, std::size_t size) {
        if (error == asio::error::eof) {
          error_code ignored;
          target.shutdown(Target::shutdown_send, ignored);
          if (++ended == 2) {
            lifetime.close();
          }
          return;
        }
        if (error || !size) {
          lifetime.close();
          return;
        }
        asio::async_write(target, asio::buffer(buffer.data(), size), [&source, &target, &buffer, &ended, &lifetime](error_code write_error, std::size_t) {
          if (write_error) {
            lifetime.close();
          } else {
            pump_stream(source, target, buffer, ended, lifetime);
          }
        });
      });
    }

    /**
     * @brief Relay raw bytes bidirectionally between a usbmuxd stream socket and a local TCP service.
     * @param io Asio I/O context driving the relay.
     * @param usb Connected usbmuxd stream socket.
     * @param local Connected local TCP socket.
     * @param stop Stop token aborting the relay.
     */
    void relay_tcp(asio::io_context &io, mux_socket &usb, tcp::socket &local, std::stop_token stop) {
      std::array<char, 64 * 1024> to_local;
      std::array<char, 64 * 1024> to_usb;
      relay_lifetime lifetime {io, usb, local, stop};
      unsigned ended = 0;
      pump_stream(usb, local, to_local, ended, lifetime);
      pump_stream(local, usb, to_usb, ended, lifetime);
      io.run();
    }

    /**
     * @brief Relay 2-byte big-endian length-framed UDP datagrams between `usbmuxd` and a local UDP service.
     * @param io Asio I/O context driving the relay.
     * @param usb Connected usbmuxd stream socket.
     * @param local Connected local UDP socket.
     * @param stop Stop token aborting the relay.
     */
    void relay_udp(asio::io_context &io, mux_socket &usb, udp::socket &local, std::stop_token stop) {
      std::array<unsigned char, 2> header {};
      std::array<char, max_datagram> to_local;
      std::array<char, max_datagram + 2> to_usb;
      relay_lifetime lifetime {io, usb, local, stop};
      std::function<void()> receive_usb;
      std::function<void()> receive_local;

      receive_usb = [&]() {
        asio::async_read(usb, asio::buffer(header), [&](error_code error, std::size_t) {
          if (error) {
            lifetime.close();
            return;
          }
          const auto size = (std::size_t(header[0]) << 8) | header[1];
          if (size > to_local.size()) {
            lifetime.close();
            return;
          }
          asio::async_read(usb, asio::buffer(to_local.data(), size), [&, size](error_code body_error, std::size_t) {
            if (body_error) {
              lifetime.close();
              return;
            }
            local.async_send(asio::buffer(to_local.data(), size), [&](error_code send_error, std::size_t) {
              if (send_error && !udp_target_unreachable(send_error)) {
                lifetime.close();
              } else {
                receive_usb();
              }
            });
          });
        });
      };

      receive_local = [&]() {
        local.async_receive(asio::buffer(to_usb.data() + 2, max_datagram), [&](error_code error, std::size_t size) {
          if (udp_target_unreachable(error)) {
            receive_local();
            return;
          }
          if (error) {
            lifetime.close();
            return;
          }
          to_usb[0] = static_cast<char>(size >> 8);
          to_usb[1] = static_cast<char>(size);
          asio::async_write(usb, asio::buffer(to_usb.data(), size + 2), [&](error_code write_error, std::size_t) {
            if (write_error) {
              lifetime.close();
            } else {
              receive_local();
            }
          });
        });
      };

      receive_usb();
      receive_local();
      io.run();
    }

    /**
     * @brief Serve a direct USB video channel (`OPEN <id> 7`) after token publication and `'V'` readiness.
     * @param stop Stop token aborting the video channel.
     * @param mux_socket_path Path to the `usbmuxd` Unix domain socket.
     * @param device `usbmuxd` device identifier.
     * @param session Active USB tunnel session UUID.
     * @param id Peer channel identifier requested by VoidLink.
     * @param token Single-use UUID token advertised to VoidLink for HTTPS launch/resume binding.
     */
    void run_video(
      std::stop_token stop,
      const std::string &mux_socket_path,
      unsigned device,
      const std::string &session,
      std::uint32_t id,
      const std::string &token
    ) {
      asio::io_context io;
      auto usb = connect_device(io, mux_socket_path, device, stop);
      auto channel = std::make_shared<video_channel>();
      const auto expires = std::chrono::steady_clock::now() + video_offer_lifetime;
      {
        std::lock_guard lock {video_offers_mutex};
        if (!video_offers.emplace(token, video_offer_t {channel, expires}).second) {
          return;
        }
      }
      try {
        send_header(usb, {{"type", "video"}, {"session", session}, {"id", id}, {"token", token}}, stop);
        // The client signals once its common-c receive thread is ready.
        while (!stop.stop_requested() && channel->active() && std::chrono::steady_clock::now() < expires) {
          char start {};
          error_code error;
          const auto count = usb.read_some(asio::buffer(&start, 1), error);
          if (would_block(error)) {
            std::this_thread::sleep_for(5ms);
            continue;
          }
          if (error || count != 1 || start != 'V' || !channel->claimed.load()) {
            break;
          }
          channel->reader_started();
          std::vector<char> batch;
          while (!stop.stop_requested() && channel->active()) {
            if (channel->next_batch(batch)) {
              const auto bytes = batch.size();
              transfer(usb, batch.data(), bytes, true, stop, channel.get());
              channel->complete_batch(bytes);
            } else {
              if (!channel->active()) {
                break;
              }
              char byte {};
              const auto peeked = usb.receive(asio::buffer(&byte, 1), mux_socket::message_peek, error);
              if (peeked > 0 || !would_block(error)) {
                break;
              }
            }
          }
          break;
        }
      } catch (const std::exception &error) {
        BOOST_LOG(debug) << "Direct USB video channel " << id << " on device " << device << " ended: " << error.what();
      }
      channel->close();
      std::lock_guard lock {video_offers_mutex};
      if (const auto it = video_offers.find(token); it != video_offers.end() && it->second.channel.lock() == channel) {
        video_offers.erase(it);
      }
    }

    /**
     * @brief Open a local GameStream TCP or UDP endpoint and relay it over a dedicated usbmuxd connection.
     * @param stop Stop token aborting the channel.
     * @param mux_socket_path Path to the `usbmuxd` Unix domain socket.
     * @param device `usbmuxd` device identifier.
     * @param session Active USB tunnel session UUID.
     * @param channel Peer channel identifier requested by VoidLink.
     * @param service Zero-based service index (`0..2` TCP, `3..6` UDP).
     * @param local Local IP address where Sunshine's GameStream services listen.
     * @param ports Ordered GameStream service ports.
     */
    void run_channel(
      std::stop_token stop,
      const std::string &mux_socket_path,
      unsigned device,
      const std::string &session,
      std::uint32_t channel,
      unsigned service,
      const asio::ip::address &local,
      const ports_t &ports
    ) {
      asio::io_context io;
      const nlohmann::json header {{"type", "channel"}, {"session", session}, {"id", channel}};
      if (service < 3) {
        tcp::socket endpoint {io};
        connect_socket(io, endpoint, {local, ports[service]}, stop);
        endpoint.set_option(tcp::no_delay(true));
        auto usb = connect_device(io, mux_socket_path, device, stop);
        send_header(usb, header, stop);
        relay_tcp(io, usb, endpoint, stop);
      } else {
        udp::socket endpoint {io};
        endpoint.connect({local, ports[service]});
        auto usb = connect_device(io, mux_socket_path, device, stop);
        send_header(usb, header, stop);
        relay_udp(io, usb, endpoint, stop);
      }
    }

    /**
     * @brief Stoppable background worker thread with non-blocking completion tracking.
     */
    struct worker_t {
      std::shared_ptr<std::atomic_bool> done;  ///< Set to `true` when the worker callable exits.
      std::jthread thread;  ///< Joinable worker thread stopped automatically on destruction.

      /**
       * @brief Launch `work` on a new `std::jthread` with exception isolation.
       * @param work Callable accepting a `std::stop_token`.
       */
      explicit worker_t(auto work):
          worker_t(std::make_shared<std::atomic_bool>(false), std::move(work)) {
      }

    private:
      worker_t(std::shared_ptr<std::atomic_bool> completion, auto work):
          done {completion},
          thread {[completion = std::move(completion), work = std::move(work)](std::stop_token stop) {
            try {
              work(stop);
            } catch (const std::exception &error) {
              BOOST_LOG(debug) << "VoidLink USB channel worker ended: " << error.what();
            }
            completion->store(true);
          }} {
      }
    };

    /**
     * @brief Maintain the control connection to VoidLink on one USB device and dispatch `OPEN` requests.
     * @param stop Stop token signaling device teardown.
     * @param mux_socket_path Path to the `usbmuxd` Unix domain socket.
     * @param device `usbmuxd` device identifier.
     * @param session Session UUID sent in the offer and all child channel headers.
     * @param host_id Sunshine host UUID.
     * @param host_name Sunshine host display name.
     * @param local Local IP address for Sunshine's GameStream endpoints.
     * @param ports Ordered GameStream service ports.
     * @param make_session Generator returning fresh UUID strings for direct-video tokens.
     */
    void run_device(
      std::stop_token stop,
      const std::string &mux_socket_path,
      unsigned device,
      const std::string &session,
      const std::string &host_id,
      const std::string &host_name,
      const asio::ip::address &local,
      const ports_t &ports,
      const std::function<std::string()> &make_session
    ) {
      asio::io_context io;
      auto control = connect_device(io, mux_socket_path, device, stop);
      send_header(
        control,
        {
          {"type", "offer"},
          {"session", session},
          {"hostId", host_id},
          {"hostName", host_name},
          {"ports", ports},
          {"directVideo", true},
        },
        stop
      );

      std::unordered_map<std::uint32_t, worker_t> channels;
      std::string commands;
      std::array<char, 1024> buffer;
      error_code read_error;
      std::size_t count = 0;
      bool completed = false;

      auto read_command = [&]() {
        completed = false;
        control.async_read_some(asio::buffer(buffer), [&](error_code error, std::size_t size) {
          read_error = error;
          count = size;
          completed = true;
        });
      };

      {
        std::stop_callback stop_control {stop, [&]() {
                                           asio::post(io, [&]() {
                                             error_code ignored;
                                             control.close(ignored);
                                           });
                                         }};
        read_command();
        while (!stop.stop_requested()) {
          io.run_for(100ms);
          io.restart();
          std::erase_if(channels, [](const auto &entry) {
            return entry.second.done->load();
          });
          if (!completed) {
            continue;
          }
          if (read_error || !count) {
            break;
          }
          commands.append(buffer.data(), count);
          for (std::size_t newline; (newline = commands.find('\n')) != std::string::npos;) {
            const auto line = commands.substr(0, newline);
            commands.erase(0, newline + 1);
            if (!line.starts_with("OPEN ") || line.size() > 32) {
              return;
            }
            std::uint32_t id = 0;
            unsigned service = 0;
            const auto *end = line.data() + line.size();
            const auto id_result = std::from_chars(line.data() + 5, end, id);
            if (id_result.ec != std::errc {} || id == 0 || id_result.ptr == end || *id_result.ptr != ' ') {
              return;
            }
            const auto service_result = std::from_chars(id_result.ptr + 1, end, service);
            if (service_result.ec != std::errc {} || service_result.ptr != end || service > direct_video_service) {
              return;
            }
            if (service == legacy_video_service || service == mic_service) {
              // VoidLink never binds the legacy video slot and Sunshine has no microphone stream,
              // so relaying either would reach whatever local process owns that port.
              BOOST_LOG(debug) << "Ignoring OPEN " << id << " for unused service " << service << " on USB device " << device;
              continue;
            }
            if (channels.size() >= max_channels || channels.contains(id)) {
              BOOST_LOG(debug) << "Ignoring OPEN " << id << " service " << service << " on USB device " << device
                               << (channels.contains(id) ? ": duplicate channel id"sv : ": channel limit reached"sv);
              continue;
            }
            channels.try_emplace(id, [&, id, service](std::stop_token channel_stop) {
              if (service == direct_video_service) {
                run_video(channel_stop, mux_socket_path, device, session, id, make_session());
              } else {
                run_channel(channel_stop, mux_socket_path, device, session, id, service, local, ports);
              }
            });
          }
          if (commands.size() > 32) {
            break;
          }
          read_command();
        }
      }
    }
  }  // namespace

  bool video_channel::enqueue(std::vector<char> batch) {
    std::lock_guard lock {mutex_};
    if (closed_ || batch.empty()) {
      return false;
    }
    if (batch.size() > max_video_queue - std::min(max_video_queue, queued_bytes_ + in_flight_bytes_)) {
      queue_.clear();
      queued_bytes_ = 0;
      ready_.notify_one();
      return false;
    }
    queued_bytes_ += batch.size();
    queue_.push_back(std::move(batch));
    ready_.notify_one();
    return true;
  }

  bool video_channel::next_batch(std::vector<char> &batch) {
    std::unique_lock lock {mutex_};
    ready_.wait_for(lock, 100ms, [&]() {
      return closed_ || !queue_.empty();
    });
    if (closed_ || queue_.empty()) {
      return false;
    }
    batch = std::move(queue_.front());
    queued_bytes_ -= batch.size();
    in_flight_bytes_ += batch.size();
    queue_.pop_front();
    return true;
  }

  void video_channel::complete_batch(std::size_t bytes) {
    std::lock_guard lock {mutex_};
    in_flight_bytes_ = bytes >= in_flight_bytes_ ? 0 : in_flight_bytes_ - bytes;
    ready_.notify_one();
  }

  bool video_channel::active() const {
    std::lock_guard lock {mutex_};
    return !closed_;
  }

  bool video_channel::wait_for_reader(std::chrono::milliseconds timeout) {
    std::unique_lock lock {mutex_};
    ready_.wait_for(lock, timeout, [&]() {
      return closed_ || reader_started_;
    });
    return reader_started_ && !closed_;
  }

  void video_channel::reader_started() {
    std::lock_guard lock {mutex_};
    reader_started_ = true;
    ready_.notify_all();
  }

  void video_channel::close() {
    std::lock_guard lock {mutex_};
    closed_ = true;
    queue_.clear();
    queued_bytes_ = 0;
    in_flight_bytes_ = 0;
    ready_.notify_all();
  }

  std::shared_ptr<video_channel> claim_video(std::string_view token) {
    if (token.size() != 36) {
      return {};
    }
    std::lock_guard lock {video_offers_mutex};
    const auto entry = video_offers.find(std::string(token));
    if (entry == video_offers.end()) {
      return {};
    }
    auto channel = entry->second.channel.lock();
    const bool expired = std::chrono::steady_clock::now() >= entry->second.expires;
    video_offers.erase(entry);
    if (expired || !channel || !channel->active()) {
      return {};
    }
    channel->claimed.store(true);
    return channel;
  }

#ifdef SUNSHINE_TESTS
  namespace test_support {
    void offer_video(std::string token, std::shared_ptr<video_channel> channel, std::chrono::steady_clock::time_point expires) {
      std::lock_guard lock {video_offers_mutex};
      video_offers.insert_or_assign(std::move(token), video_offer_t {std::move(channel), expires});
    }
  }  // namespace test_support
#endif

  bool append_video_datagram(std::vector<char> &batch, std::string_view prefix, std::string_view payload) {
    if (payload.empty() || payload.size() > max_datagram || prefix.size() > max_datagram - payload.size()) {
      return false;
    }
    const auto size = prefix.size() + payload.size();
    batch.push_back(static_cast<char>(size >> 8));
    batch.push_back(static_cast<char>(size));
    if (!prefix.empty()) {
      batch.insert(batch.end(), prefix.begin(), prefix.end());
    }
    batch.insert(batch.end(), payload.begin(), payload.end());
    return true;
  }

  void run(
    std::stop_token stop,
    std::string host_id,
    std::string host_name,
    std::string local_address,
    ports_t ports,
    std::function<std::string()> make_session,
    std::string mux_socket_path
  ) {
    error_code address_error;
    const auto local = asio::ip::make_address(local_address, address_error);
    if (address_error || local.is_unspecified() || local.is_multicast()) {
      BOOST_LOG(error) << "VoidLink USB streaming cannot start: invalid local address ["sv << local_address << ']';
      return;
    }

    std::string discovery_error;
    while (!stop.stop_requested()) {
      std::unordered_map<unsigned, worker_t> devices;
      std::set<unsigned> attached_usb_devices;
      std::unordered_map<unsigned, std::chrono::steady_clock::time_point> next_retry_at;

      auto ensure_device_worker = [&](unsigned id) {
        if (stop.stop_requested() || devices.size() >= max_devices || devices.contains(id)) {
          return;
        }
        devices.try_emplace(id, [&, id, session = make_session()](std::stop_token device_stop) {
          run_device(device_stop, mux_socket_path, id, session, host_id, host_name, local, ports, make_session);
        });
      };

      auto reap_and_retry_devices = [&]() {
        const auto now = std::chrono::steady_clock::now();
        for (auto it = devices.begin(); it != devices.end();) {
          if (it->second.done->load()) {
            const auto id = it->first;
            it = devices.erase(it);
            if (attached_usb_devices.contains(id)) {
              next_retry_at[id] = now + device_retry_interval;
            }
          } else {
            ++it;
          }
        }
        for (const auto id : attached_usb_devices) {
          if (stop.stop_requested() || devices.size() >= max_devices) {
            break;
          }
          if (devices.contains(id)) {
            continue;
          }
          if (const auto retry_it = next_retry_at.find(id); retry_it != next_retry_at.end() && now < retry_it->second) {
            continue;
          }
          next_retry_at.erase(id);
          ensure_device_worker(id);
        }
      };

      try {
        asio::io_context io;
        auto listen_socket = open_mux(io, mux_socket_path, stop);
        const auto listen_reply = mux_request(listen_socket, "Listen", {}, stop);
        const auto *result = plist_value(listen_reply, "Number");
        if (!result || result->get_value<int>(-1) != 0) {
          throw std::runtime_error("usbmuxd Listen failed");
        }

        if (!discovery_error.empty()) {
          BOOST_LOG(info) << "VoidLink USB discovery is available again"sv;
          discovery_error.clear();
        }

        std::array<char, mux_header_size> event_header {};
        std::string event_body;
        bool listen_failed = false;

        auto handle_listen_event = [&](const pt::ptree &dict) {
          const auto *message_type = plist_value(dict, "MessageType");
          if (!message_type) {
            return;
          }
          if (message_type->data() == "Attached") {
            const auto *props = plist_value(dict, "Properties");
            const auto *connection = props ? plist_value(*props, "ConnectionType") : nullptr;
            const auto *id_field = plist_value(dict, "DeviceID");
            if (!id_field && props) {
              id_field = plist_value(*props, "DeviceID");
            }
            const auto id = id_field ? id_field->get_value<unsigned>(0) : 0;
            if (id != 0 && connection && connection->data() == "USB") {
              attached_usb_devices.insert(id);
              next_retry_at.erase(id);
              ensure_device_worker(id);
            }
          } else if (message_type->data() == "Detached") {
            const auto *id_field = plist_value(dict, "DeviceID");
            const auto id = id_field ? id_field->get_value<unsigned>(0) : 0;
            if (id != 0) {
              attached_usb_devices.erase(id);
              next_retry_at.erase(id);
              devices.erase(id);
            }
          }
        };

        std::function<void()> read_next_event;
        read_next_event = [&]() {
          asio::async_read(listen_socket, asio::buffer(event_header), [&](error_code error, std::size_t) {
            if (error) {
              listen_failed = true;
              return;
            }
            const auto size = get_u32(event_header.data());
            const auto type = get_u32(event_header.data() + 8);
            if (size < event_header.size() || size > max_mux_message_size || type != mux_type_plist) {
              listen_failed = true;
              return;
            }
            event_body.resize(size - event_header.size());
            asio::async_read(listen_socket, asio::buffer(event_body), [&](error_code body_error, std::size_t) {
              if (body_error) {
                listen_failed = true;
                return;
              }
              try {
                handle_listen_event(parse_plist_dict(event_body));
              } catch (const std::exception &) {
                listen_failed = true;
                return;
              }
              read_next_event();
            });
          });
        };

        {
          std::stop_callback stop_listen {stop, [&]() {
                                            asio::post(io, [&]() {
                                              error_code ignored;
                                              listen_socket.close(ignored);
                                            });
                                          }};
          read_next_event();
          while (!stop.stop_requested() && !listen_failed) {
            io.run_for(100ms);
            io.restart();
            reap_and_retry_devices();
          }
        }

        if (!stop.stop_requested() && listen_failed) {
          throw std::runtime_error("usbmuxd event stream closed");
        }
      } catch (const std::exception &failure) {
        if (!stop.stop_requested() && discovery_error != failure.what()) {
          discovery_error = failure.what();
          BOOST_LOG(warning) << "VoidLink USB discovery unavailable: " << discovery_error;
        }
      }

      devices.clear();
      for (int i = 0; i < 20 && !stop.stop_requested(); ++i) {
        std::this_thread::sleep_for(100ms);
      }
    }
  }
}  // namespace usb_stream_tunnel
