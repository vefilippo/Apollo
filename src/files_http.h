/**
 * @file src/files_http.h
 * @brief The /files/v1/ requests: file transfer for paired clients that are streaming.
 */
#pragma once

// standard includes
#include <chrono>
#include <cstdint>
#include <functional>
#include <memory>
#include <optional>
#include <ostream>
#include <string>
#include <string_view>
#include <thread>
#include <vector>

// lib includes
#include <Simple-Web-Server/server_http.hpp>

// local includes
#include "crypto.h"
#include "files.h"

namespace files {
  /// Upper limit for a whole request on the HTTPS server: one chunk and its headers.
  constexpr std::size_t MAX_REQUEST = MAX_CHUNK + 1024 * 1024;

  /// A paired client as it is configured right now.
  struct client_t {
    std::string uuid;
    std::string name;
    crypto::PERM perm;
  };

  /// The files of the signed-in user.
  class user_files_t {
  public:
    virtual ~user_files_t() = default;
    /// Tells users apart, so an upload never goes on as somebody else.
    virtual std::string id() = 0;
    virtual result_t<std::vector<place_t>> places() = 0;
    virtual result_t<listing_t> list(const std::string &path, std::uint64_t offset, std::uint64_t limit) = 0;
    virtual result_t<stat_t> stat(const std::string &path) = 0;
    virtual result_t<piece_t> read(const std::string &path, const std::string &tag, std::uint64_t offset, std::uint64_t length) = 0;
    virtual result_t<sink_ptr_t> open_upload(const std::string &dir, const std::string &name, std::uint64_t size, const std::string &id) = 0;
  };

  /// What the requests need from the rest of the program. Called from several threads, on every request.
  /// They must stay valid after the service is stopped, because a stuck thread may still use them.
  struct host_t {
    std::function<bool()> enabled;
    /// The client that authenticated the connection, or std::nullopt if it isn't paired any more.
    std::function<std::optional<client_t>(const std::shared_ptr<void> &identity)> client;
    std::function<bool(const std::string &uuid)> streaming;
    std::function<result_t<std::unique_ptr<user_files_t>>()> user;
  };

#ifdef _WIN32
  /// The files of the user at the console, never with elevated rights.
  result_t<std::unique_ptr<user_files_t>> console_user_files();
#endif

  enum class route_e {
    info,
    places,
    list,
    stat,
    read,
    upload_start,
    upload_chunk,
    upload_finish,
    upload_cancel,
  };

  struct request_t {
    std::shared_ptr<void> identity;
    std::string path;
    std::string query;
    std::string body;
  };

  struct answer_t {
    int status = 200;
    std::string body;
    std::string type = "application/json";
    bool close = false;  ///< Close the connection afterwards
  };

  struct limits_t {
    std::size_t workers = 8;
    std::size_t workers_per_client = 4;  ///< So one client's slow disk leaves workers for the others
    /**
     * Requests being answered, until the answer is really sent. Each can hold about two pieces of
     * MAX_CHUNK in memory. opossum.play is one client for all its users; with 8, several of them can
     * upload and download at once while others browse, and a second client always has as many.
     */
    std::size_t requests = 16;
    std::size_t requests_per_client = 8;
    std::chrono::milliseconds housekeeping = std::chrono::minutes(1);  ///< Also how long a repeated refusal stays out of the log
    std::chrono::milliseconds download_logged = std::chrono::seconds(5);  ///< Before a download of the same file from its start is logged again
    std::chrono::milliseconds stop_grace = std::chrono::seconds(1);  ///< At shutdown, before disk calls are cancelled
    std::chrono::milliseconds stop_limit = std::chrono::seconds(5);  ///< At shutdown, before stuck threads are left behind
  };

  /**
   * @brief Answers the requests on its own threads, so a slow disk never holds up the web server.
   */
  class service_t {
  public:
    explicit service_t(host_t host, limits_t limits = {});
    ~service_t();

    /// The client that made a connection, as it is now.
    std::optional<client_t> identify(const std::shared_ptr<void> &identity) const;

    /**
     * @brief Reserve a place for one request of a client.
     * @return Keep it until the answer is sent. Empty if there are too many already.
     */
    std::shared_ptr<void> admit(const client_t &client, route_e route);

    /**
     * @brief Run a request on a worker.
     * @param work Makes the answer. May still be running after stop() if the disk is stuck.
     * @param reply Sends it. Never called or kept after stop().
     */
    void post(const std::string &client, std::function<answer_t()> work, std::function<void(answer_t)> reply);

    /// Answer one request. Blocks for as long as the disk does, except for `info` and `upload/cancel`.
    answer_t answer(route_e route, const request_t &request);

    /// answer() for a worker, which may outlive this object.
    std::function<answer_t(route_e, const request_t &)> answerer() const;

    /// Finish what is running, drop what is waiting and discard all open uploads. Returns within limits_t::stop_limit.
    void stop();

  private:
    struct core_t;
    /// Shared with the threads, so one that is stuck can be left behind.
    std::shared_ptr<core_t> core;
    std::vector<std::thread> threads;
  };

  /// Tie something to a response, to be released when the response has been sent or dropped.
  void hold_until_sent(std::ostream &response, std::shared_ptr<void> held);

  answer_t not_paired(const std::string &path);
  answer_t fail(error_e error);

  struct endpoint_t {
    const char *method;
    const char *path;
    route_e route;
  };

  constexpr endpoint_t ENDPOINTS[] {
    {"GET", "^/files/v1/info$", route_e::info},
    {"POST", "^/files/v1/places$", route_e::places},
    {"POST", "^/files/v1/list$", route_e::list},
    {"POST", "^/files/v1/stat$", route_e::stat},
    {"POST", "^/files/v1/read$", route_e::read},
    {"POST", "^/files/v1/upload/start$", route_e::upload_start},
    {"POST", "^/files/v1/upload/chunk$", route_e::upload_chunk},
    {"POST", "^/files/v1/upload/finish$", route_e::upload_finish},
    {"POST", "^/files/v1/upload/cancel$", route_e::upload_cancel},
  };

  /**
   * @brief Add the requests to a server. Call before it starts.
   * @details The service must be stopped after the server has stopped and before it is destroyed.
   */
  template<class T>
  void serve(SimpleWeb::ServerBase<T> &server, service_t &service) {
    server.config.max_request_streambuf_size = MAX_REQUEST;

    for (auto &endpoint : ENDPOINTS) {
      server.resource[endpoint.path][endpoint.method] = [&service, route = endpoint.route](auto response, auto request) {
        auto send = [response](const answer_t &answer) {
          response->write((SimpleWeb::StatusCode) answer.status, answer.body, {{"Content-Type", answer.type}});
          response->close_connection_after_response = answer.close;
        };
        auto take = [](auto &request) {
          request_t copy {request->userp, request->path, request->query_string, std::string(request->content.size(), '\0')};
          request->content.read(copy.body.data(), copy.body.size());
          return copy;
        };

        // These two never wait for a disk and must work when everything else is busy
        if (route == route_e::info || route == route_e::upload_cancel) {
          send(service.answer(route, take(request)));
          return;
        }

        auto client = service.identify(request->userp);
        if (!client) {
          send(not_paired(request->path));
          return;
        }
        auto place = service.admit(*client, route);
        if (!place) {
          send(fail(error_e::too_many));
          return;
        }
        hold_until_sent(*response, std::move(place));

        service.post(
          client->uuid,
          [answer = service.answerer(), route, take, request = std::move(request)]() mutable {
            // The server reuses the request once the response is sent, so take what is needed first
            auto copy = take(request);
            request.reset();
            return answer(route, copy);
          },
          send
        );
      };
    }
  }
}  // namespace files
