/**
 * @file tests/unit/test_speedtest.cpp
 * @brief Tests for the built-in speed test: tickets, parameter checks and access.
 */
#include "../tests_common.h"

#include <src/crypto.h>
#include <src/speedtest.h>

using namespace std::literals;
namespace ip = boost::asio::ip;

namespace {
  const auto IP_A = ip::make_address("1.2.3.4");
  const auto IP_B = ip::make_address("5.6.7.8");

  class SpeedTestTickets: public ::testing::Test {
  protected:
    void SetUp() override {
      speedtest::reset_for_tests();
    }
  };
}  // namespace

TEST_F(SpeedTestTickets, IssueAndRedeem) {
  auto t = speedtest::issue_ticket("uuid-a", IP_A);
  ASSERT_TRUE(t);
  EXPECT_TRUE(speedtest::redeem_ticket(t->ticket, IP_A));
}

TEST_F(SpeedTestTickets, SingleUse) {
  auto t = speedtest::issue_ticket("uuid-a", IP_A);
  ASSERT_TRUE(t);
  EXPECT_TRUE(speedtest::redeem_ticket(t->ticket, IP_A));
  EXPECT_FALSE(speedtest::redeem_ticket(t->ticket, IP_A));
}

TEST_F(SpeedTestTickets, Expired) {
  auto now = std::chrono::steady_clock::now();
  auto t = speedtest::issue_ticket("uuid-a", IP_A, now);
  ASSERT_TRUE(t);
  EXPECT_FALSE(speedtest::redeem_ticket(t->ticket, IP_A, now + 61s));
}

TEST_F(SpeedTestTickets, WrongIp) {
  auto t = speedtest::issue_ticket("uuid-a", IP_A);
  ASSERT_TRUE(t);
  EXPECT_FALSE(speedtest::redeem_ticket(t->ticket, IP_B));
}

TEST_F(SpeedTestTickets, MappedIpv4MatchesPlainIpv4) {
  auto t = speedtest::issue_ticket("uuid-a", IP_A);
  ASSERT_TRUE(t);
  EXPECT_TRUE(speedtest::redeem_ticket(t->ticket, ip::make_address("::ffff:1.2.3.4")));
}

TEST_F(SpeedTestTickets, UnknownTicketRefused) {
  EXPECT_FALSE(speedtest::redeem_ticket("abcdefghijklmnopqrstuvwxyz0123456789"sv, IP_A));
}

TEST_F(SpeedTestTickets, RateLimitPerClient) {
  auto now = std::chrono::steady_clock::now();
  for (int i = 0; i < 20; ++i) {
    ASSERT_TRUE(speedtest::issue_ticket("uuid-a", IP_A, now)) << i;
  }
  EXPECT_FALSE(speedtest::issue_ticket("uuid-a", IP_A, now));
  EXPECT_TRUE(speedtest::issue_ticket("uuid-b", IP_A, now));
  EXPECT_TRUE(speedtest::issue_ticket("uuid-a", IP_A, now + 61s));
}

TEST_F(SpeedTestTickets, TicketFormat) {
  auto t = speedtest::issue_ticket("uuid-a", IP_A);
  ASSERT_TRUE(t);
  ASSERT_EQ(t->ticket.size(), 36u);
  for (char c : t->ticket) {
    EXPECT_TRUE((c >= 'a' && c <= 'z') || (c >= '0' && c <= '9')) << c;
  }
}

namespace {
  speedtest::params_t good_params() {
    return {true, true, 1, 10'000'000, 4, 1200};
  }
}  // namespace

TEST(SpeedTestParams, ParsesIperfJson) {
  auto p = speedtest::parse_params(R"({"udp":true,"reverse":true,"omit":0,"parallel":1,"bandwidth":10000000,"time":4,"len":1200,"client_version":"3.17"})"sv);
  ASSERT_TRUE(p);
  EXPECT_TRUE(p->udp);
  EXPECT_TRUE(p->reverse);
  EXPECT_EQ(p->parallel, 1);
  EXPECT_EQ(p->bandwidth, 10'000'000);
  EXPECT_EQ(p->time, 4);
  EXPECT_EQ(p->len, 1200);
  EXPECT_EQ(speedtest::validate_params(*p), "");
}

TEST(SpeedTestParams, MissingUdpOrReverseMeansFalse) {
  auto p = speedtest::parse_params(R"({"parallel":1,"bandwidth":1000000,"time":4,"len":1200})"sv);
  ASSERT_TRUE(p);
  EXPECT_FALSE(p->udp);
  EXPECT_FALSE(p->reverse);
  EXPECT_NE(speedtest::validate_params(*p), "");
}

TEST(SpeedTestParams, Rejects) {
  auto p = good_params();
  p.udp = false;
  EXPECT_NE(speedtest::validate_params(p), "");
  p = good_params();
  p.reverse = false;
  EXPECT_NE(speedtest::validate_params(p), "");
  p = good_params();
  p.parallel = 2;
  EXPECT_NE(speedtest::validate_params(p), "");
  p = good_params();
  p.bandwidth = 100'000'001;
  EXPECT_NE(speedtest::validate_params(p), "");
  p = good_params();
  p.bandwidth = 0;
  EXPECT_NE(speedtest::validate_params(p), "");
  p = good_params();
  p.time = 11;
  EXPECT_NE(speedtest::validate_params(p), "");
  p = good_params();
  p.time = 0;
  EXPECT_NE(speedtest::validate_params(p), "");
  p = good_params();
  p.len = 1501;
  EXPECT_NE(speedtest::validate_params(p), "");
  p = good_params();
  p.len = 63;
  EXPECT_NE(speedtest::validate_params(p), "");
}

TEST(SpeedTestParams, ParseGarbage) {
  EXPECT_FALSE(speedtest::parse_params("{"sv));
  EXPECT_FALSE(speedtest::parse_params(""sv));
}

TEST(SpeedTestAccess, RequiresViewPermission) {
  using crypto::PERM;
  EXPECT_TRUE(speedtest::ticket_allowed(PERM::_default));
  EXPECT_TRUE(speedtest::ticket_allowed(PERM::_all));
  EXPECT_TRUE(speedtest::ticket_allowed(PERM::launch));
  EXPECT_FALSE(speedtest::ticket_allowed(PERM::list));
  EXPECT_FALSE(speedtest::ticket_allowed(PERM::_no));
}

// Server integration tests: the real iperf3 client against the built-in server.
// They need C:\Tools\iperf3\iperf3.exe (or IPERF3 in the environment) and are skipped without it.

#include <boost/endian/conversion.hpp>
#include <boost/property_tree/json_parser.hpp>
#include <cstdio>
#include <filesystem>
#include <future>
#include <sstream>
#include <thread>

namespace {
  std::string iperf3_path() {
    if (auto env = std::getenv("IPERF3")) {
      return env;
    }
    return "C:/Tools/iperf3/iperf3.exe";
  }

  struct iperf_result_t {
    int exit_code;
    std::string output;
  };

  iperf_result_t run_iperf3(const std::string &args) {
    auto cmd = "\"" + iperf3_path() + "\" " + args + " 2>&1";
    iperf_result_t r {-1, {}};
    FILE *pipe = popen(cmd.c_str(), "r");
    if (!pipe) {
      return r;
    }
    char buf[4096];
    while (auto n = std::fread(buf, 1, sizeof(buf), pipe)) {
      r.output.append(buf, n);
    }
    r.exit_code = pclose(pipe);
    return r;
  }

  boost::property_tree::ptree parse_json(const std::string &s) {
    boost::property_tree::ptree tree;
    std::istringstream in {s.substr(s.find('{'))};
    boost::property_tree::read_json(in, tree);
    return tree;
  }

  constexpr std::uint16_t TEST_PORT = 49022;

  class SpeedTestServer: public ::testing::Test {
  protected:
    void SetUp() override {
      if (!std::filesystem::exists(iperf3_path())) {
        GTEST_SKIP() << "iperf3 not found at " << iperf3_path();
      }
      speedtest::reset_for_tests();
      speedtest::accept_any_cookie_for_tests(false);
      server = speedtest::start_on(TEST_PORT, net::IPV4);
      ASSERT_TRUE(server);
    }

    void TearDown() override {
      server.reset();
      speedtest::accept_any_cookie_for_tests(false);
      speedtest::set_session_timeout_for_tests(speedtest::SESSION_TIMEOUT);
    }

    std::unique_ptr<platf::deinit_t> server;
  };
}  // namespace

TEST_F(SpeedTestServer, RealIperfClientGetsRequestedRate) {
  speedtest::accept_any_cookie_for_tests(true);
  auto r = run_iperf3("-c 127.0.0.1 -p 49022 -u -R -b 10M -t 2 -l 1200 -J");
  ASSERT_EQ(r.exit_code, 0) << r.output;
  auto json = parse_json(r.output);
  auto bps = json.get<double>("end.sum.bits_per_second");
  auto lost = json.get<double>("end.sum.lost_percent");
  EXPECT_NEAR(bps, 10'000'000, 2'000'000) << r.output;
  EXPECT_LT(lost, 1.0) << r.output;
}

TEST_F(SpeedTestServer, RefusesClientWithoutTicket) {
  auto r = run_iperf3("-c 127.0.0.1 -p 49022 -u -R -b 1M -t 1 -l 1200");
  EXPECT_NE(r.exit_code, 0) << r.output;
  EXPECT_NE(r.output.find("busy"), std::string::npos) << r.output;  // iperf3's text for ACCESS_DENIED
}

TEST_F(SpeedTestServer, RefusesTcpMode) {
  speedtest::accept_any_cookie_for_tests(true);
  auto r = run_iperf3("-c 127.0.0.1 -p 49022 -R -t 1");
  EXPECT_NE(r.exit_code, 0) << r.output;
}

TEST_F(SpeedTestServer, RefusesSecondClientWhileBusy) {
  speedtest::accept_any_cookie_for_tests(true);
  auto first = std::async(std::launch::async, [] {
    return run_iperf3("-c 127.0.0.1 -p 49022 -u -R -b 1M -t 3 -l 1200");
  });
  std::this_thread::sleep_for(1s);
  auto second = run_iperf3("-c 127.0.0.1 -p 49022 -u -R -b 1M -t 1 -l 1200");
  EXPECT_NE(second.exit_code, 0) << second.output;
  EXPECT_NE(second.output.find("busy"), std::string::npos) << second.output;
  EXPECT_EQ(first.get().exit_code, 0);
}

TEST_F(SpeedTestServer, FreeAgainAfterClientVanishes) {
  speedtest::accept_any_cookie_for_tests(true);
  {
    // Open the control connection, send a valid cookie and vanish.
    boost::asio::io_context io;
    boost::asio::ip::tcp::socket s(io);
    s.connect({boost::asio::ip::make_address("127.0.0.1"), TEST_PORT});
    std::string cookie(37, 'a');
    cookie.back() = '\0';
    boost::asio::write(s, boost::asio::buffer(cookie));
    std::this_thread::sleep_for(200ms);
  }
  std::this_thread::sleep_for(500ms);
  auto r = run_iperf3("-c 127.0.0.1 -p 49022 -u -R -b 1M -t 1 -l 1200");
  EXPECT_EQ(r.exit_code, 0) << r.output;
}

// Manual interop check with Pheme's client (tests/speedtest in Pheme, test apolloServer):
//   test_sunshine.exe --gtest_also_run_disabled_tests --gtest_filter=SpeedTestInterop.DISABLED_Serve
// serves any cookie on port 49122 for SPEEDTEST_SERVE_SECONDS (default 60).
TEST(SpeedTestInterop, DISABLED_Serve) {
  speedtest::accept_any_cookie_for_tests(true);
  auto server = speedtest::start_on(49122, net::IPV4);
  ASSERT_TRUE(server);
  auto seconds = std::getenv("SPEEDTEST_SERVE_SECONDS") ? std::atoi(std::getenv("SPEEDTEST_SERVE_SECONDS")) : 60;
  std::this_thread::sleep_for(std::chrono::seconds(seconds));
  server.reset();
  speedtest::accept_any_cookie_for_tests(false);
}

// Review fixes: a raw client to drive the server into specific states.
namespace {
  struct raw_client_t {
    boost::asio::io_context io;
    boost::asio::ip::tcp::socket tcp {io};
    boost::asio::ip::udp::socket udp {io};

    void connect() {
      tcp.connect({boost::asio::ip::make_address("127.0.0.1"), TEST_PORT});
    }

    void send_cookie(const std::string &cookie36) {
      std::string cookie = cookie36;
      cookie.push_back('\0');
      boost::asio::write(tcp, boost::asio::buffer(cookie));
    }

    signed char read_state() {
      signed char state = 0;
      boost::asio::read(tcp, boost::asio::buffer(&state, 1));
      return state;
    }

    void send_state(signed char state) {
      boost::asio::write(tcp, boost::asio::buffer(&state, 1));
    }

    void send_json(const std::string &json) {
      auto len = boost::endian::native_to_big(static_cast<std::uint32_t>(json.size()));
      boost::asio::write(tcp, boost::asio::buffer(&len, 4));
      boost::asio::write(tcp, boost::asio::buffer(json));
    }

    std::string read_json() {
      std::uint32_t len;
      boost::asio::read(tcp, boost::asio::buffer(&len, 4));
      std::string json(boost::endian::big_to_native(len), '\0');
      boost::asio::read(tcp, boost::asio::buffer(json));
      return json;
    }

    void udp_connect() {
      udp.open(boost::asio::ip::udp::v4());
      udp.connect({boost::asio::ip::make_address("127.0.0.1"), TEST_PORT});
      auto msg = boost::endian::native_to_little(std::uint32_t {0x36373839});
      udp.send(boost::asio::buffer(&msg, 4));
      std::uint32_t reply = 0;
      udp.receive(boost::asio::buffer(&reply, 4));
    }
  };

  const std::string PARAMS = R"({"udp":true,"reverse":true,"parallel":1,"bandwidth":1000000,"time":1,"len":1200})";
}  // namespace

TEST_F(SpeedTestServer, RealTicketIsAcceptedOverTheNetwork) {
  auto ticket = speedtest::issue_ticket("uuid-net", boost::asio::ip::make_address("127.0.0.1"));
  ASSERT_TRUE(ticket);
  raw_client_t c;
  c.connect();
  c.send_cookie(ticket->ticket);
  EXPECT_EQ(c.read_state(), 9);  // PARAM_EXCHANGE
}

TEST_F(SpeedTestServer, IdleConnectionDoesNotHoldTheSlot) {
  speedtest::accept_any_cookie_for_tests(true);
  raw_client_t idle;
  idle.connect();  // never sends a cookie
  std::this_thread::sleep_for(200ms);
  auto r = run_iperf3("-c 127.0.0.1 -p 49022 -u -R -b 1M -t 1 -l 1200");
  EXPECT_EQ(r.exit_code, 0) << r.output;
}

TEST_F(SpeedTestServer, CancelDuringUdpWaitFreesTheSlot) {
  speedtest::accept_any_cookie_for_tests(true);
  {
    raw_client_t c;
    c.connect();
    c.send_cookie(std::string(36, 'a'));
    ASSERT_EQ(c.read_state(), 9);
    c.send_json(PARAMS);
    ASSERT_EQ(c.read_state(), 10);  // CREATE_STREAMS: the server now waits for UDP
    c.send_state(12);  // CLIENT_TERMINATE
  }
  std::this_thread::sleep_for(300ms);
  auto r = run_iperf3("-c 127.0.0.1 -p 49022 -u -R -b 1M -t 1 -l 1200");
  EXPECT_EQ(r.exit_code, 0) << r.output;
}

TEST_F(SpeedTestServer, StaleUdpConnectDoesNotHijackTheStream) {
  speedtest::accept_any_cookie_for_tests(true);
  boost::asio::io_context io;
  boost::asio::ip::udp::socket stale(io, boost::asio::ip::udp::endpoint(boost::asio::ip::udp::v4(), 0));
  auto msg = boost::endian::native_to_little(std::uint32_t {0x36373839});
  stale.send_to(boost::asio::buffer(&msg, 4), {boost::asio::ip::make_address("127.0.0.1"), TEST_PORT});
  std::this_thread::sleep_for(100ms);

  auto r = run_iperf3("-c 127.0.0.1 -p 49022 -u -R -b 5M -t 2 -l 1200 -J");
  ASSERT_EQ(r.exit_code, 0) << r.output;
  auto json = parse_json(r.output);
  EXPECT_LT(json.get<double>("end.sum.lost_percent"), 1.0) << r.output;
  EXPECT_NEAR(json.get<double>("end.sum.bits_per_second"), 5'000'000, 1'000'000) << r.output;
}

TEST_F(SpeedTestServer, ClientSilentAfterResultsFreesTheSlot) {
  speedtest::accept_any_cookie_for_tests(true);
  speedtest::set_session_timeout_for_tests(1s);
  raw_client_t c;
  c.connect();
  c.send_cookie(std::string(36, 'a'));
  ASSERT_EQ(c.read_state(), 9);
  c.send_json(PARAMS);
  ASSERT_EQ(c.read_state(), 10);
  c.udp_connect();
  ASSERT_EQ(c.read_state(), 1);
  ASSERT_EQ(c.read_state(), 2);
  std::this_thread::sleep_for(300ms);
  c.send_state(4);  // TEST_END
  ASSERT_EQ(c.read_state(), 13);
  c.send_json(R"({"streams":[]})");
  c.read_json();
  ASSERT_EQ(c.read_state(), 14);
  // Never send IPERF_DONE and keep the connection open.
  std::this_thread::sleep_for(1500ms);
  auto r = run_iperf3("-c 127.0.0.1 -p 49022 -u -R -b 1M -t 1 -l 1200");
  EXPECT_EQ(r.exit_code, 0) << r.output;
}
