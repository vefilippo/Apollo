/**
 * @file src/speedtest.h
 * @brief Built-in speed test for paired clients: an iperf3-compatible server
 *        (UDP, reverse mode, one stream) gated by one-time tickets.
 */
#pragma once

// standard includes
#include <chrono>
#include <cstdint>
#include <memory>
#include <optional>
#include <string>
#include <string_view>

// lib includes
#include <boost/asio/ip/address.hpp>

// local includes
#include "crypto.h"
#include "network.h"
#include "platform/common.h"

namespace speedtest {
  /// Offset of the speed test port from the base port (TCP control and UDP data).
  constexpr auto PORT = 22;
  constexpr auto TICKET_LIFETIME = std::chrono::seconds(60);
  constexpr auto TICKET_LENGTH = 36;
  constexpr auto MAX_TICKETS_PER_MINUTE = 20;

  constexpr std::int64_t MAX_BANDWIDTH = 100'000'000;  ///< bits per second
  constexpr int MAX_TIME = 10;  ///< seconds
  constexpr int MIN_LEN = 64;
  constexpr int MAX_LEN = 1500;

  /// Longest wait for any single step of a test (control or UDP).
  constexpr std::chrono::milliseconds SESSION_TIMEOUT {10'000};

  struct ticket_t {
    std::string ticket;
    std::uint16_t port;
  };

  /// The iperf3 test parameters the server cares about.
  struct params_t {
    bool udp;
    bool reverse;
    int parallel;
    std::int64_t bandwidth;
    int time;
    int len;
  };

  /**
   * @brief Whether a paired client with these permissions may get a ticket.
   * @details Same right as streaming: view (or launch).
   */
  bool ticket_allowed(crypto::PERM perm);

  /**
   * @brief Issue a single-use ticket bound to client_ip.
   * @return std::nullopt when client_uuid asked for too many tickets in the last minute.
   */
  std::optional<ticket_t> issue_ticket(const std::string &client_uuid, const boost::asio::ip::address &client_ip, std::chrono::steady_clock::time_point now = std::chrono::steady_clock::now());

  /**
   * @brief Consume a ticket presented as the iperf3 cookie by peer_ip.
   * @return true if the ticket existed, was not expired and was issued to peer_ip.
   */
  bool redeem_ticket(std::string_view cookie, const boost::asio::ip::address &peer_ip, std::chrono::steady_clock::time_point now = std::chrono::steady_clock::now());

  /// Parse iperf3's parameter JSON; std::nullopt if it is not a JSON object.
  std::optional<params_t> parse_params(std::string_view json);

  /// Empty when the parameters are within the limits, otherwise the reason.
  std::string validate_params(const params_t &params);

  /// Forget all tickets and rate-limit history.
  void reset_for_tests();

  /**
   * @brief Accept any cookie instead of requiring a ticket. Tests only: lets the
   *        stock iperf3 client, which sends a random cookie, exercise the server.
   */
  void accept_any_cookie_for_tests(bool accept);

  /// Shorten SESSION_TIMEOUT. Tests only.
  void set_session_timeout_for_tests(std::chrono::milliseconds timeout);

  /**
   * @brief Start the speed test server on the configured port (base port + PORT).
   * @return Handle that stops the server when destroyed, or nullptr when disabled
   *         in the config or the port can't be bound.
   */
  std::unique_ptr<platf::deinit_t> start();

  /// Start the speed test server on an explicit port and address family.
  std::unique_ptr<platf::deinit_t> start_on(std::uint16_t port, net::af_e af);
}  // namespace speedtest
