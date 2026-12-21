/**
 * @file src/speedtest.cpp
 * @brief Built-in speed test for paired clients.
 */
// standard includes
#include <deque>
#include <map>
#include <mutex>
#include <sstream>

// lib includes
#include <boost/property_tree/json_parser.hpp>
#include <boost/property_tree/ptree.hpp>

// local includes
#include "network.h"
#include "speedtest.h"

namespace pt = boost::property_tree;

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
}  // namespace speedtest
