#include "common.hpp"
#include <net/if.h>
#include <net/ethernet.h>
#include <netpacket/packet.h>
#include <poll.h>
#include <deque>
#include <iomanip>
#include <tuple>

using Clock=std::chrono::steady_clock;
using Key=std::tuple<uint16_t,uint32_t,uint16_t>; // single client and TCP only
static uint16_t u16(const uint8_t* p) { uint16_t n; memcpy(&n,p,2); return ntohs(n); }
static uint32_t u32(const uint8_t* p) { uint32_t n; memcpy(&n,p,4); return ntohl(n); }
struct Direction{
    unsigned packets=0,bytes=0,payload=0,data_packets=0,flags=0;
    bool fin=false,confirmed=false;
    uint32_t next=0;
};
struct Session{
    Direction d[2];
    int64_t first=0,last=0,peak=0,previous_data=0,write_pause=0;
    int recent=0;
    Clock::time_point seen;
    bool reset=false;
    void update(int dir,int64_t t,const uint8_t* tcp,int len,int bytes) {
        seen=Clock::now();
        t=std::max(t,last);
        if(last) peak=std::max(peak,t-last);
        last=t;
        auto& a=d[dir]; auto& b=d[1-dir];
        uint8_t f=tcp[13]; a.flags|=f;
        ++a.packets; a.bytes+=len; a.payload+=bytes;
        if(bytes>0){
            ++a.data_packets;
            if(dir==0){
                if(previous_data) write_pause=std::max(write_pause,t-previous_data);
                previous_data=t;
            }
        }
        if(f&TH_RST) reset=true;
        if(f&TH_FIN){ a.fin=true; a.next=u32(tcp+4)+bytes+1; }
        if((f&TH_ACK) && b.fin && u32(tcp+8)==b.next) b.confirmed=true;
    }
    bool closed() const { return reset || (d[0].confirmed && d[1].confirmed); }
};

class Sensor {
    std::map<Key,Session> active;
    std::deque<int64_t> window;
    std::ofstream out{"/data/flows.csv"};
    const uint32_t cli=ntohl(inet_addr(client_ip)), cat=ntohl(inet_addr(catalog_ip)),
                   arc=ntohl(inet_addr(archive_ip));
    void finish(const Key& k, const Session& s){
        auto [sport,server,port]=k;
        auto& a=s.d[0]; auto& b=s.d[1];
        double elapsed=(s.last-s.first)/1e6;
        out<<s.first<<','<<client_ip<<','<<sport<<','<<(server==cat?catalog_ip:archive_ip)
           <<','<<port<<",TCP,"<<elapsed<<','<<a.packets<<','<<b.packets
           <<','<<a.bytes<<','<<b.bytes<<','<<a.payload<<','<<b.payload
           <<','<<a.data_packets<<','<<b.data_packets<<','<<a.flags<<','<<b.flags
           <<','<<elapsed/std::max(1u,a.packets+b.packets-1)<<','<<s.peak/1e6
           <<','<<s.write_pause/1e6<<','<<s.recent<<','<<int(s.reset)
           <<','<<(s.reset?"rst":s.closed()?"fin":"timeout")<<'\n';
        ++finished;
        if(finished%20==0) out.flush();
        check(out.good(),"Capture write failed");
    }
public:
    size_t finished=0,matched=0,late=0;
    Sensor(){
        out<<"start_ns,src_ip,src_port,dst_ip,dst_port,proto,duration_ms,pkts_up,pkts_down,"
             "ip_up,ip_down,data_up,data_down,segments_up,segments_down,flags_up,flags_down,"
             "iat_mean_ms,iat_max_ms,write_gap_ms,starts_50ms,rst,end_reason\n";
        out<<std::fixed<<std::setprecision(6);
    }
    void packet(const uint8_t* p,int n,int64_t t){
        if(n<40 || (p[0]>>4)!=4 || p[9]!=IPPROTO_TCP || (u16(p+6)&0x3fff)) return;
        int ih=(p[0]&15)*4, len=u16(p+2);
        if(ih<20 || n<ih+20) return;
        const uint8_t* tcp=p+ih;
        int th=(tcp[12]>>4)*4;
        if(th<20 || len<ih+th || n<len) return;
        uint32_t src=u32(p+12), dst=u32(p+16);
        if(src!=cli && dst!=cli) return;
        int dir=src!=cli;
        auto server=dir?src:dst;
        uint16_t sport=u16(tcp+(dir?2:0)), port=u16(tcp+(dir?0:2));
        if(!((server==cat && (port==catalog_port || port==spare_port)) ||
             (server==arc && port==archive_port))) return;
        ++matched;
        Key k{sport,server,port};
        auto it=active.find(k);
        if(it==active.end()){
            if(dir || !(tcp[13]&TH_SYN) || (tcp[13]&TH_ACK)){ ++late; return; }
            while(!window.empty() && t-window.front()>=50000000LL) window.pop_front();
            it=active.try_emplace(k).first;
            it->second.first=t; it->second.recent=int(window.size());
            window.push_back(t);
        }
        auto& s=it->second;
        s.update(dir,t,tcp,len,len-ih-th);
        if(s.closed()) { finish(k,s); active.erase(it); }
    }
    void expire(bool all){
        auto now=Clock::now();
        for(auto it=active.begin();it!=active.end();){
            if(all || now-it->second.seen>2s) {
                finish(it->first,it->second); it=active.erase(it);
            } else ++it;
        }
        out.flush();
    }
};

int main() try {
    check(!fs::exists("/data/ready") && !fs::exists("/data/flows.csv"),"Use a fresh data directory");
    int fd=socket(AF_PACKET,SOCK_DGRAM,htons(ETH_P_ALL)); syscheck(fd,"AF_PACKET");
    sockaddr_ll addr{}; addr.sll_family=AF_PACKET; addr.sll_protocol=htons(ETH_P_ALL);
    addr.sll_ifindex=if_nametoindex("eth0"); check(addr.sll_ifindex>0,"No eth0");
    syscheck(bind(fd,(sockaddr*)&addr,sizeof addr),"bind sensor");
    int one=1; syscheck(setsockopt(fd,SOL_SOCKET,SO_TIMESTAMPNS,&one,sizeof one),"timestamps");
    Sensor sensor; mark("/data/ready");
    auto tick=Clock::now(), start=tick;
    pollfd input{fd,POLLIN,0};
    while(true){
        int n=poll(&input,1,25);
        if(n<0 && errno==EINTR) continue;
        syscheck(n,"poll sensor");
        if(n>0){
            uint8_t prefix[128]{};
            alignas(cmsghdr) char ctrl[CMSG_SPACE(sizeof(timespec))]{};
            iovec iov{prefix,sizeof prefix};
            msghdr m{}; m.msg_iov=&iov; m.msg_iovlen=1;
            m.msg_control=ctrl; m.msg_controllen=sizeof ctrl;
            // MSG_TRUNC returns the original network-layer length. Only headers are parsed.
            int len=recvmsg(fd,&m,MSG_TRUNC); syscheck(len,"recvmsg");
            int64_t ns=0;
            for(auto c=CMSG_FIRSTHDR(&m);c;c=CMSG_NXTHDR(&m,c)){
                if(c->cmsg_level==SOL_SOCKET && c->cmsg_type==SCM_TIMESTAMPNS){
                    timespec ts{}; memcpy(&ts,CMSG_DATA(c),sizeof ts);
                    ns=ts.tv_sec*1000000000LL+ts.tv_nsec;
                }
            }
            check(ns>0,"No kernel timestamp"); sensor.packet(prefix,len,ns);
        }
        if(Clock::now()-tick>=100ms){
            tick=Clock::now(); sensor.expire(false);
            if(fs::exists("/data/done") && n==0) break;
            check(tick-start<300s,"Client did not finish in 300 s");
        }
    }
    sensor.expire(true);
    struct { unsigned received,drops; } stats{};
    socklen_t sl=sizeof stats;
    syscheck(getsockopt(fd,SOL_PACKET,PACKET_STATISTICS,&stats,&sl),"packet statistics");
    close(fd);
    std::ofstream audit("/data/capture.json");
    audit<<"{\"sessions\":"<<sensor.finished<<",\"matched_packets\":"<<sensor.matched
         <<",\"unassigned\":"<<sensor.late<<",\"socket_drops\":"<<stats.drops<<"}\n";
    audit.close(); check(audit.good(),"Capture audit write failed");
    std::cout<<sensor.finished<<" sessions, "<<sensor.matched<<" packets, "<<stats.drops<<" drops\n";
    check(!stats.drops && sensor.finished>0,"Incomplete capture");
    mark("/data/captured");
    return 0;
} catch(const std::exception& e){ std::cerr<<e.what()<<'\n'; return 1; }
