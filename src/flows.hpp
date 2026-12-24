#pragma once
#include <algorithm>
#include <cstdint>
#include <deque>
#include <map>
#include <ostream>
#include <span>
#include <stdexcept>

namespace flow {
using Byte=std::uint8_t;
using View=std::span<const Byte>;
inline int u16(View p,int offset){return 256*p[offset]+p[offset+1];}
struct Direction{
    long packets=0,bytes=0,payload=0,flags=0;
};
struct Session{
    int port=0,starts=0;
    long long first=0,last=0,max_gap=0;
    Direction up,down;
};
class Table{
    std::map<int,Session> rows;
    std::deque<long long> recent;
public:
    void packet(View frame,long long time){
        if(frame.size()<54 || u16(frame,12)!=0x0800) return;
        auto ip=frame.subspan(14);
        if(ip[0]>>4!=4 || ip[9]!=6 || (u16(ip,6)&0x3fff)) return;
        int ihl=(ip[0]&15)*4, len=u16(ip,2);
        if(ihl<20 || len<ihl+20 || ip.size()<size_t(ihl+20)) return;
        auto tcp=ip.subspan(ihl);
        int thl=(tcp[12]>>4)*4;
        if(thl<20 || len<ihl+thl || tcp.size()<size_t(thl)) return;
        auto endpoint=[&](int i,int host){
            return ip[i]==172 && ip[i+1]==29 && ip[i+2]==231 && ip[i+3]==host;
        };
        bool forward=endpoint(12,10)&&endpoint(16,20);
        if(!forward && !(endpoint(12,20)&&endpoint(16,10))) return;
        int sport=u16(tcp,forward?0:2),port=u16(tcp,forward?2:0);
        if(sport<15001 || sport>17750 || (port!=8080 && port!=8081)) return;
        int flags=tcp[13];
        if(!rows.contains(sport)){
            if(!forward || (flags&18)!=2) return;
            while(!recent.empty() && time-recent.front()>=150000) recent.pop_front();
            recent.push_back(time);
            auto& s=rows[sport];
            s.first=s.last=time;
            s.port=port;
            s.starts=int(recent.size());
        }
        auto& s=rows.at(sport);
        if(port!=s.port) throw std::runtime_error("port reuse");
        time=std::max(time,s.last);
        s.max_gap=std::max(s.max_gap,time-s.last);
        s.last=time;
        auto& d=forward?s.up:s.down;
        d.packets++;
        d.bytes+=len;
        d.payload+=len-ihl-thl;
        d.flags|=flags;
    }
    const auto& all() const{return rows;}
    void write(std::ostream& out) const {
        out<<"sport,src,dst,dport,proto,start_us,duration_us,pk_up,pk_down,bytes_up,bytes_down,"
              "payload_up,payload_down,flags_up,flags_down,mean_gap_us,max_gap_us,starts_150ms\n";
        for(auto& [key,s]:rows){
            auto& u=s.up; auto& d=s.down;
            long long dt=s.last-s.first;
            out<<key<<",172.29.231.10,172.29.231.20,"<<s.port<<",TCP,"<<s.first<<','<<dt
               <<','<<u.packets<<','<<d.packets<<','<<u.bytes<<','<<d.bytes<<','<<u.payload<<','<<d.payload
               <<','<<u.flags<<','<<d.flags<<','<<dt/std::max(1L,u.packets+d.packets-1)
               <<','<<s.max_gap<<','<<s.starts<<'\n';
        }
    }
};
}
