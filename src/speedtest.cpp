/**
 * @file src/speedtest.cpp
 * @brief Built-in speed test for paired clients.
 */
// standard includes
#include <array>
#include <atomic>
#include <cstring>
#include <deque>
#include <map>
#include <mutex>
#include <sstream>
#include <thread>
#include <variant>
#include <vector>

// lib includes
#include <boost/asio.hpp>
#include <boost/asio/experimental/awaitable_operators.hpp>
#include <boost/endian/conversion.hpp>
#include <boost/property_tree/json_parser.hpp>
#include <boost/property_tree/ptree.hpp>

// local includes
#include "config.h"
#include "logging.h"
#include "network.h"
#include "speedtest.h"
#include "utility.h"

namespace pt = boost::property_tree;
namespace asio = boost::asio;
using asio::ip::tcp;
using asio::ip::udp;
using namespace std::literals;
using namespace asio::experimental::awaitable_operators;

namespace speedtest {
  namespace {
    using clock = std::chrono::steady_clock;

    struct entry_t {
      boost::asio::ip::address ip;
      clock::time_point expires;
    };

    std::mutex tickets_mutex;
    std::map<std::string, entry_t, std::less<>> tickets;
    std::map<std::string, std::deque<clock::time_point>> issued;

    boost::asio::ip::address normalize(const boost::asio::ip::address &addr) {
      if (addr.is_v6() && addr.to_v6().is_v4_mapped()) {
        return boost::asio::ip::make_address_v4(boost::asio::ip::v4_mapped, addr.to_v6());
      }
      return addr;
    }

    void purge(clock::time_point now) {
      for (auto it = tickets.begin(); it != tickets.end();) {
        it = it->second.expires <= now ? tickets.erase(it) : std::next(it);
      }
      for (auto it = issued.begin(); it != issued.end();) {
        auto &times = it->second;
        while (!times.empty() && times.front() + std::chrono::minutes(1) <= now) {
          times.pop_front();
        }
        it = times.empty() ? issued.erase(it) : std::next(it);
      }
    }
  }  // namespace

  bool ticket_allowed(crypto::PERM perm) {
    return !!(perm & crypto::PERM::_allow_view);
  }

  std::optional<ticket_t> issue_ticket(const std::string &client_uuid, const boost::asio::ip::address &client_ip, clock::time_point now) {
    std::lock_guard lock(tickets_mutex);
    purge(now);

    auto &times = issued[client_uuid];
    if (times.size() >= MAX_TICKETS_PER_MINUTE) {
      return std::nullopt;
    }
    times.push_back(now);

    auto ticket = crypto::rand_alphabet(TICKET_LENGTH, "abcdefghijklmnopqrstuvwxyz0123456789");
    tickets[ticket] = {normalize(client_ip), now + TICKET_LIFETIME};
    return ticket_t {ticket, net::map_port(PORT)};
  }

  bool redeem_ticket(std::string_view cookie, const boost::asio::ip::address &peer_ip, clock::time_point now) {
    std::lock_guard lock(tickets_mutex);
    purge(now);

    auto it = tickets.find(cookie);
    if (it == tickets.end()) {
      return false;
    }
    if (it->second.ip != normalize(peer_ip)) {
      // A ticket presented from the wrong address is burned: it was leaked or guessed.
      tickets.erase(it);
      return false;
    }
    tickets.erase(it);
    return true;
  }

  std::optional<params_t> parse_params(std::string_view json) {
    try {
      pt::ptree tree;
      std::istringstream in {std::string {json}};
      pt::read_json(in, tree);
      return params_t {
        tree.get<bool>("udp", false),
        tree.get<bool>("reverse", false),
        tree.get<int>("parallel", 1),
        tree.get<std::int64_t>("bandwidth", 0),
        tree.get<int>("time", 0),
        tree.get<int>("len", 0),
      };
    } catch (const std::exception &) {
      return std::nullopt;
    }
  }

  std::string validate_params(const params_t &p) {
    if (!p.udp) {
      return "only UDP tests are supported";
    }
    if (!p.reverse) {
      return "only reverse mode (server sends) is supported";
    }
    if (p.parallel != 1) {
      return "only one stream is supported";
    }
    if (p.bandwidth < 1 || p.bandwidth > MAX_BANDWIDTH) {
      return "bandwidth must be between 1 bit/s and 100 Mbit/s";
    }
    if (p.time < 1 || p.time > MAX_TIME) {
      return "time must be between 1 and 10 seconds";
    }
    if (p.len < MIN_LEN || p.len > MAX_LEN) {
      return "datagram length must be between 64 and 1500 bytes";
    }
    return {};
  }

  void reset_for_tests() {
    std::lock_guard lock(tickets_mutex);
    tickets.clear();
    issued.clear();
  }

  namespace {
    std::atomic<bool> any_cookie {false};

    // iperf3 control states (sent as one signed byte).
    constexpr signed char TEST_START = 1;
    constexpr signed char TEST_RUNNING = 2;
    constexpr signed char TEST_END = 4;
    constexpr signed char PARAM_EXCHANGE = 9;
    constexpr signed char CREATE_STREAMS = 10;
    constexpr signed char CLIENT_TERMINATE = 12;
    constexpr signed char EXCHANGE_RESULTS = 13;
    constexpr signed char DISPLAY_RESULTS = 14;
    constexpr signed char IPERF_DONE = 16;
    constexpr signed char ACCESS_DENIED = -1;
    constexpr signed char SERVER_ERROR = -2;

    constexpr std::uint32_t UDP_CONNECT_MSG = 0x36373839;
    constexpr std::uint32_t UDP_CONNECT_REPLY = 0x39383736;
    constexpr std::size_t COOKIE_SIZE = TICKET_LENGTH + 1;
    constexpr std::uint32_t MAX_JSON = 64 * 1024;
    constexpr auto COOKIE_TIMEOUT = std::chrono::milliseconds {3000};
    constexpr int MAX_UNAUTHENTICATED = 8;
    std::atomic<std::int64_t> session_timeout_ms {SESSION_TIMEOUT.count()};

    struct session_error: std::runtime_error {
      using std::runtime_error::runtime_error;
    };

    /// Completion token: fail with operation_aborted after SESSION_TIMEOUT.
    std::chrono::milliseconds session_timeout() {
      return std::chrono::milliseconds {session_timeout_ms.load()};
    }

    auto deadline() {
      return asio::cancel_after(session_timeout(), asio::use_awaitable);
    }

    class server_t: public platf::deinit_t {
    public:
      server_t(tcp::acceptor &&acceptor, udp::socket &&udp_sock, std::unique_ptr<asio::io_context> io):
          io {std::move(io)},
          acceptor {std::move(acceptor)},
          udp_sock {std::move(udp_sock)} {
        asio::co_spawn(*this->io, accept_loop(), asio::detached);
        thread = std::thread {[this]() {
          this->io->run();
        }};
      }

      ~server_t() override {
        io->stop();
        thread.join();
      }

    private:
      asio::awaitable<void> accept_loop() {
        for (;;) {
          auto [ec, sock] = co_await acceptor.async_accept(asio::as_tuple(asio::use_awaitable));
          if (ec) {
            if (ec == asio::error::operation_aborted) {
              co_return;
            }
            continue;
          }
          if (unauthenticated >= MAX_UNAUTHENTICATED) {
            // Too many connections that haven't shown a ticket yet: don't let them pile up.
            signed char state = ACCESS_DENIED;
            boost::system::error_code ignored;
            asio::write(sock, asio::buffer(&state, 1), ignored);
            continue;
          }
          asio::co_spawn(acceptor.get_executor(), session(std::move(sock)), asio::detached);
        }
      }

      static asio::awaitable<void> send_state(tcp::socket &sock, signed char state) {
        co_await asio::async_write(sock, asio::buffer(&state, 1), deadline());
      }

      /// Read one control state; never throws, so it can race the sender with ||.
      static asio::awaitable<std::pair<boost::system::error_code, signed char>> read_state_nothrow(tcp::socket &sock) {
        signed char state = 0;
        auto [ec, n] = co_await asio::async_read(sock, asio::buffer(&state, 1), asio::as_tuple(asio::use_awaitable));
        co_return std::pair {ec, state};
      }

      static asio::awaitable<signed char> read_state(tcp::socket &sock) {
        signed char state;
        co_await asio::async_read(sock, asio::buffer(&state, 1), deadline());
        co_return state;
      }

      static asio::awaitable<std::string> read_json(tcp::socket &sock) {
        std::uint32_t len_be;
        co_await asio::async_read(sock, asio::buffer(&len_be, 4), deadline());
        auto len = boost::endian::big_to_native(len_be);
        if (len > MAX_JSON) {
          throw session_error("parameter block too large");
        }
        std::string json(len, '\0');
        co_await asio::async_read(sock, asio::buffer(json), deadline());
        co_return json;
      }

      static asio::awaitable<void> write_json(tcp::socket &sock, const std::string &json) {
        auto len_be = boost::endian::native_to_big(static_cast<std::uint32_t>(json.size()));
        std::array<asio::const_buffer, 2> bufs {asio::buffer(&len_be, 4), asio::buffer(json)};
        co_await asio::async_write(sock, bufs, deadline());
      }

      asio::awaitable<void> session(tcp::socket sock) {
        boost::system::error_code ec;
        auto peer = net::normalize_address(sock.remote_endpoint(ec).address());
        if (ec) {
          co_return;
        }

        // The ticket is checked before the one-test slot is taken, so a connection
        // without one (a port scan, an idle socket) never blocks a real test.
        bool holds_slot = false;
        auto release = util::fail_guard([&]() {
          if (holds_slot) {
            busy = false;
          }
        });

        try {
          std::array<char, COOKIE_SIZE> cookie;
          ++unauthenticated;
          auto [read_ec, n] = co_await asio::async_read(sock, asio::buffer(cookie), asio::cancel_after(std::min(COOKIE_TIMEOUT, session_timeout()), asio::as_tuple(asio::use_awaitable)));
          --unauthenticated;
          if (read_ec) {
            co_return;
          }
          if (!any_cookie && !redeem_ticket(std::string_view {cookie.data(), TICKET_LENGTH}, peer)) {
            BOOST_LOG(info) << "Speed test: refused "sv << peer.to_string() << " (no valid ticket)"sv;
            co_await send_state(sock, ACCESS_DENIED);
            co_return;
          }
          if (busy.exchange(true)) {
            // One test at a time: iperf3 shows "the server is busy running a test".
            co_await send_state(sock, ACCESS_DENIED);
            co_return;
          }
          holds_slot = true;

          co_await send_state(sock, PARAM_EXCHANGE);
          auto params = parse_params(co_await read_json(sock));
          auto reason = params ? validate_params(*params) : "unreadable parameters"s;
          if (!reason.empty()) {
            BOOST_LOG(info) << "Speed test: refused "sv << peer.to_string() << ": "sv << reason;
            co_await send_state(sock, SERVER_ERROR);
            // iperf3 reads i_errno and errno after SERVER_ERROR.
            std::array<std::uint32_t, 2> codes {0, 0};
            co_await asio::async_write(sock, asio::buffer(codes), deadline());
            co_return;
          }

          drain_udp();  // connect datagrams left over from an earlier test
          co_await send_state(sock, CREATE_STREAMS);
          // Also watch the control connection, so a client that gives up is noticed at once.
          auto connected = co_await (wait_udp_connect(peer) || read_state_nothrow(sock));
          if (connected.index() == 1) {
            co_return;  // the client ended the test or went away
          }
          auto maybe_client = std::get<0>(connected);
          if (!maybe_client) {
            throw session_error("no UDP connect datagram (is the UDP port blocked?)");
          }
          auto client = *maybe_client;

          BOOST_LOG(info) << "Speed test: sending "sv << params->bandwidth / 1000 << " kbit/s for "sv << params->time << " s to "sv << client.address().to_string();
          co_await send_state(sock, TEST_START);
          co_await send_state(sock, TEST_RUNNING);

          stats_t stats;
          auto started = std::chrono::steady_clock::now();
          auto result = co_await (send_stream(*params, client, stats) || read_state_nothrow(sock));
          signed char state;
          if (result.index() == 0) {
            // Sent for the longest allowed time without TEST_END: wait for it now.
            state = co_await read_state(sock);
          } else {
            auto [ec, read] = std::get<1>(result);
            if (ec) {
              throw session_error("control connection lost: " + ec.message());
            }
            state = read;
          }
          auto seconds = std::chrono::duration<double>(std::chrono::steady_clock::now() - started).count();
          if (state != TEST_END) {
            BOOST_LOG(info) << "Speed test: client ended the test early ("sv << (int) state << ")"sv;
            co_return;
          }

          co_await send_state(sock, EXCHANGE_RESULTS);
          co_await read_json(sock);  // the client's results: not needed
          co_await write_json(sock, results_json(stats, seconds));
          co_await send_state(sock, DISPLAY_RESULTS);
          co_await asio::async_read(sock, asio::buffer(&state, 1), asio::cancel_after(session_timeout(), asio::as_tuple(asio::use_awaitable)));  // IPERF_DONE, or the client closes

          BOOST_LOG(info) << "Speed test: done, "sv << stats.packets << " packets sent to "sv << client.address().to_string();
        } catch (const std::exception &e) {
          BOOST_LOG(info) << "Speed test with "sv << peer.to_string() << " ended: "sv << e.what();
        }
      }

      /// Discard queued datagrams, e.g. connect messages a client re-sent after its test began.
      void drain_udp() {
        std::array<std::uint8_t, 2048> buf;
        udp::endpoint from;
        boost::system::error_code ec;
        while (udp_sock.available(ec) > 0 && !ec) {
          udp_sock.receive_from(asio::buffer(buf), from, 0, ec);
        }
      }

      static bool is_connect_msg(const std::uint8_t *data, std::size_t n) {
        if (n != 4) {
          return false;
        }
        std::uint32_t value;
        std::memcpy(&value, data, 4);
        return boost::endian::little_to_native(value) == UDP_CONNECT_MSG || boost::endian::big_to_native(value) == UDP_CONNECT_MSG;
      }

      /// Wait for iperf3's UDP connect datagram from the control connection's address and answer it.
      /// std::nullopt when none arrives in time. Never throws, so it can race the control socket.
      asio::awaitable<std::optional<udp::endpoint>> wait_udp_connect(const asio::ip::address &peer) {
        auto give_up = std::chrono::steady_clock::now() + session_timeout();
        for (;;) {
          auto left = give_up - std::chrono::steady_clock::now();
          if (left <= 0s) {
            co_return std::nullopt;
          }
          std::array<std::uint8_t, 2048> buf;
          udp::endpoint from;
          auto [ec, n] = co_await udp_sock.async_receive_from(asio::buffer(buf), from, asio::cancel_after(left, asio::as_tuple(asio::use_awaitable)));
          if (ec == asio::error::operation_aborted) {
            co_return std::nullopt;
          }
          if (ec || !is_connect_msg(buf.data(), n) || net::normalize_address(from.address()) != peer) {
            // Receive errors (Windows reports ICMP "port unreachable" from earlier tests here),
            // other datagrams, or someone else.
            continue;
          }
          // iperf3 writes this 32-bit value in the sender's byte order, which is little endian
          // on every platform Pheme and Apollo run on.
          auto reply = boost::endian::native_to_little(UDP_CONNECT_REPLY);
          boost::system::error_code send_ec;
          udp_sock.send_to(asio::buffer(&reply, 4), from, 0, send_ec);
          co_return from;
        }
      }

      struct stats_t {
        std::uint64_t packets = 0;
        std::uint64_t bytes = 0;
      };

      /// Send paced datagrams for at most MAX_TIME + 2 seconds (the client normally ends the test first).
      asio::awaitable<void> send_stream(const params_t &params, const udp::endpoint &client, stats_t &stats) {
        asio::steady_timer timer(co_await asio::this_coro::executor);
        std::vector<std::uint8_t> datagram(params.len, 0);
        auto start = std::chrono::steady_clock::now();
        auto stop = start + std::chrono::seconds(std::min(params.time, MAX_TIME) + 2);
        std::uint32_t seq = 0;

        for (auto now = start; now < stop; now = std::chrono::steady_clock::now()) {
          auto elapsed_us = std::chrono::duration_cast<std::chrono::microseconds>(now - start).count();
          auto owed = static_cast<std::uint64_t>(params.bandwidth * elapsed_us / 1'000'000 / (params.len * 8));
          for (int burst = 0; stats.packets < owed && burst < 1000; ++burst) {
            auto wall = std::chrono::system_clock::now().time_since_epoch();
            auto sec = std::chrono::duration_cast<std::chrono::seconds>(wall);
            auto usec = std::chrono::duration_cast<std::chrono::microseconds>(wall - sec);
            std::array<std::uint32_t, 3> header {
              boost::endian::native_to_big(static_cast<std::uint32_t>(sec.count())),
              boost::endian::native_to_big(static_cast<std::uint32_t>(usec.count())),
              boost::endian::native_to_big(++seq),
            };
            std::memcpy(datagram.data(), header.data(), sizeof(header));
            boost::system::error_code ec;
            udp_sock.send_to(asio::buffer(datagram), client, 0, ec);
            ++stats.packets;
            stats.bytes += datagram.size();
          }
          timer.expires_after(1ms);
          co_await timer.async_wait(asio::use_awaitable);
        }
      }

      static std::string results_json(const stats_t &stats, double seconds) {
        pt::ptree stream;
        stream.put("id", 1);
        stream.put("bytes", stats.bytes);
        stream.put("retransmits", -1);
        stream.put("jitter", 0);
        stream.put("errors", 0);
        stream.put("omitted_errors", 0);
        stream.put("packets", stats.packets);
        stream.put("omitted_packets", 0);
        stream.put("start_time", 0);
        stream.put("end_time", seconds);
        pt::ptree streams;
        streams.push_back({"", stream});

        pt::ptree tree;
        tree.put("cpu_util_total", 0);
        tree.put("cpu_util_user", 0);
        tree.put("cpu_util_system", 0);
        tree.put("sender_has_retransmits", -1);
        tree.add_child("streams", streams);

        std::ostringstream out;
        pt::write_json(out, tree, false);
        // property_tree writes every value as a string; iperf3 needs numbers.
        auto json = out.str();
        std::string fixed;
        fixed.reserve(json.size());
        for (std::size_t i = 0; i < json.size(); ++i) {
          if (json[i] == '"' && i > 0 && json[i - 1] == ':') {
            auto end = json.find('"', i + 1);
            fixed.append(json, i + 1, end - i - 1);
            i = end;
          } else {
            fixed.push_back(json[i]);
          }
        }
        return fixed;
      }

      std::unique_ptr<asio::io_context> io;
      tcp::acceptor acceptor;
      udp::socket udp_sock;
      std::atomic<bool> busy {false};
      int unauthenticated = 0;  ///< connections still to show a ticket (io thread only)
      std::thread thread;
    };
  }  // namespace

  void accept_any_cookie_for_tests(bool accept) {
    any_cookie = accept;
  }

  void set_session_timeout_for_tests(std::chrono::milliseconds timeout) {
    session_timeout_ms = timeout.count();
  }

  std::unique_ptr<platf::deinit_t> start_on(std::uint16_t port, net::af_e af) {
    auto io = std::make_unique<asio::io_context>();
    boost::system::error_code ec;
    auto any = asio::ip::make_address(net::af_to_any_address_string(af));

    tcp::acceptor acceptor(*io);
    acceptor.open(any.is_v6() ? tcp::v6() : tcp::v4(), ec);
    if (!ec && any.is_v6()) {
      acceptor.set_option(asio::ip::v6_only(false), ec);
    }
    if (!ec) {
      acceptor.set_option(tcp::acceptor::reuse_address(true), ec);
      acceptor.bind({any, port}, ec);
    }
    if (!ec) {
      acceptor.listen(asio::socket_base::max_listen_connections, ec);
    }

    udp::socket udp_sock(*io);
    if (!ec) {
      udp_sock.open(any.is_v6() ? udp::v6() : udp::v4(), ec);
    }
    if (!ec && any.is_v6()) {
      udp_sock.set_option(asio::ip::v6_only(false), ec);
    }
    if (!ec) {
      udp_sock.set_option(asio::socket_base::send_buffer_size(1024 * 1024), ec);
      udp_sock.bind({any, port}, ec);
    }
    if (ec) {
      BOOST_LOG(error) << "Speed test: couldn't use port "sv << port << ": "sv << ec.message();
      return nullptr;
    }

    BOOST_LOG(info) << "Speed test: listening on port "sv << port << " (TCP and UDP)"sv;
    return std::make_unique<server_t>(std::move(acceptor), std::move(udp_sock), std::move(io));
  }

  std::unique_ptr<platf::deinit_t> start() {
    if (!config::sunshine.speed_test) {
      return nullptr;
    }
    return start_on(net::map_port(PORT), net::af_from_enum_string(config::sunshine.address_family));
  }
}  // namespace speedtest
