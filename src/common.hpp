#pragma once
#include <arpa/inet.h>
#include <netinet/tcp.h>
#include <sys/socket.h>
#include <unistd.h>
#include <algorithm>
#include <array>
#include <chrono>
#include <cstdint>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <map>
#include <sstream>
#include <stdexcept>
#include <string>
#include <thread>
#include <vector>

using namespace std::chrono_literals;
namespace fs = std::filesystem;
using std::string;
constexpr const char *client_ip="172.30.217.2", *catalog_ip="172.30.217.3", *archive_ip="172.30.217.4";
constexpr int catalog_port=8080, spare_port=8181, archive_port=9090;
inline void check(bool ok, const string& msg) { if(!ok) throw std::runtime_error(msg); }
inline void syscheck(int result, const string& msg){
    if(result<0) throw std::runtime_error(msg+": "+strerror(errno));
}
inline sockaddr_in endpoint(const char* ip, int port){
    sockaddr_in a{}; a.sin_family=AF_INET; a.sin_port=htons(port);
    check(inet_pton(AF_INET,ip,&a.sin_addr)==1,"Bad lab address"); return a;
}
inline void mark(const string& path) {
    std::ofstream s(path); s<<"ok\n"; s.close(); check(s.good(),"Cannot mark "+path);
}
inline void waitfile(const string& path, int seconds=60){
    for(int i=0;i<seconds*20;++i){
        if(fs::exists(path)) return;
        std::this_thread::sleep_for(50ms);
    }
    throw std::runtime_error("Timeout waiting for "+path);
}
inline std::vector<string> split(const string& row, char delim=','){
    std::istringstream s(row); std::vector<string> cells;
    for(string x; std::getline(s,x,delim);) cells.push_back(x);
    return cells;
}
