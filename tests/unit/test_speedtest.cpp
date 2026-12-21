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
