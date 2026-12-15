// C++ wrapper over the C API with RAII handles and exceptions.
// Usage: demo_cpp <empty work directory>
#include <cstdio>
#include <memory>
#include <stdexcept>
#include <string>
#include <fstream>
#include <iostream>
#include "latticeway.h"

namespace zt {

[[noreturn]] void raise(const char* what) {
    char buf[1024] = {0};
    zt_last_error(buf, sizeof buf);
    throw std::runtime_error(std::string(what) + ": " + buf);
}

inline void ok(int rc, const char* what) {
    if (rc != ZT_STATUS_OK) raise(what);
}

struct GatewayDeleter { void operator()(ZtGateway* g) const { zt_gateway_stop(g); } };
struct ClientDeleter { void operator()(ZtClient* c) const { zt_client_free(c); } };

class Gateway {
  public:
    explicit Gateway(const std::string& config) : h_(zt_gateway_start(config.c_str())) {
        if (!h_) raise("gateway start");
    }
    std::string address() const {
        char buf[128];
        ok(zt_gateway_address(h_.get(), buf, sizeof buf), "gateway address");
        return buf;
    }
  private:
    std::unique_ptr<ZtGateway, GatewayDeleter> h_;
};

class Client {
  public:
    Client(const std::string& config, const std::string& addr) : h_(zt_client_connect(config.c_str(), addr.c_str())) {
        if (!h_) raise("connect");
    }
    double ping() {
        double rtt = 0;
        ok(zt_client_ping(h_.get(), &rtt, nullptr), "ping");
        return rtt;
    }
    std::string send(const std::string& path) {
        int accepted = 0;
        char msg[512];
        ok(zt_client_send_file(h_.get(), path.c_str(), &accepted, msg, sizeof msg), "send file");
        if (!accepted) throw std::runtime_error(std::string("rejected: ") + msg);
        return msg;
    }
  private:
    std::unique_ptr<ZtClient, ClientDeleter> h_;
};

}  // namespace zt

int main(int argc, char** argv) {
    if (argc != 2) {
        std::cerr << "usage: " << argv[0] << " <work dir>\n";
        return 2;
    }
    const std::string root = argv[1];
    try {
        char peer[64];
        zt::ok(zt_server_init((root + "/gateway").c_str(), "gw-cpp", "127.0.0.1:0", "127.0.0.1:1", 1, peer, sizeof peer), "server init");
        zt::ok(zt_client_init((root + "/client").c_str(), "cpp-client", 1, peer, sizeof peer), "client init");
        zt::ok(zt_server_approve((root + "/gateway/server.toml").c_str(), (root + "/client/enrollment-request.json").c_str(), "ztop",
                                 (root + "/capsule.json").c_str()), "approve");
        zt::ok(zt_client_import((root + "/client/client.toml").c_str(), (root + "/capsule.json").c_str()), "import");

        zt::Gateway gw(root + "/gateway/server.toml");
        zt::Client client(root + "/client/client.toml", gw.address());
        std::cout << "ping " << client.ping() << " ms\n";
        std::ofstream(root + "/data.bin", std::ios::binary) << std::string(100000, 'z');
        std::cout << "stored as " << client.send(root + "/data.bin") << "\n";
    } catch (const std::exception& e) {
        std::cerr << "error: " << e.what() << "\n";
        return 1;
    }
    return 0;
}
