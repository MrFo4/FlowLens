#include "common.hpp"
#include <poll.h>
#include <random>

using Words = std::array<uint32_t,3>;
static void transfer(int fd, void* data, size_t n, bool writing){
    auto *p=static_cast<char*>(data);
    while(n){
        ssize_t z=writing ? send(fd,p,n,MSG_NOSIGNAL) : recv(fd,p,n,0);
        if(z<0 && errno==EINTR) continue;
        syscheck(z,"I/O"); check(z>0,"Unexpected EOF"); n-=z; p+=z;
    }
}
static void expect_end(int fd) {
    char x; check(recv(fd,&x,1,0)==0,"Expected FIN");
}
static void configure(int fd){
    int one=1; timeval tv{5,0};
    syscheck(setsockopt(fd,IPPROTO_TCP,TCP_NODELAY,&one,sizeof one),"nodelay");
    for(int flag:{SO_RCVTIMEO,SO_SNDTIMEO})
        syscheck(setsockopt(fd,SOL_SOCKET,flag,&tv,sizeof tv),"timeout");
}
static int listener(const char* ip, int port){
    int fd=socket(AF_INET,SOCK_STREAM,0); syscheck(fd,"socket");
    auto addr=endpoint(ip,port); int one=1;
    syscheck(setsockopt(fd,SOL_SOCKET,SO_REUSEADDR,&one,sizeof one),"reuse");
    syscheck(bind(fd,(sockaddr*)&addr,sizeof addr),"bind"); syscheck(listen(fd,16),"listen");
    return fd;
}
static void serve(bool archive){
    std::vector<pollfd> listeners;
    if(archive) listeners.push_back({listener(archive_ip,archive_port),POLLIN,0});
    else for(int p:{catalog_port,spare_port}) listeners.push_back({listener(catalog_ip,p),POLLIN,0});
    std::map<uint32_t,string> records;
    uint32_t serial=0;
    mark("/tmp/listening");
    while(true){
        int n=poll(listeners.data(),listeners.size(),-1);
        if(n<0 && errno==EINTR) continue;
        syscheck(n,"poll");
        for(auto& obj:listeners) if(obj.revents & POLLIN){
            int c=accept(obj.fd,nullptr,nullptr); syscheck(c,"accept");
            configure(c);
            Words h{}; transfer(c,h.data(),sizeof h,false);
            unsigned req=ntohl(h[0]), res=ntohl(h[1]), key=ntohl(h[2]);
            check(req>=sizeof h && req<=16000 && res>=4 && res<=24000,"Frame out of bounds");
            string body(req-sizeof h,0); transfer(c,body.data(),body.size(),false);
            if(archive) records[key]=body;
            uint32_t result=htonl(archive ? uint32_t(records.size()) : ++serial);
            string reply(res,archive?'A':'C'); memcpy(reply.data(),&result,4);
            transfer(c,reply.data(),reply.size(),true);
            syscheck(shutdown(c,SHUT_WR),"shutdown"); expect_end(c); close(c);
        }
    }
}

static void generate(){
    waitfile("/data/ready");
    std::ofstream labels("/data/manifest.csv");
    labels<<"session_id,round_id,block,scenario,src_port,dst_port,request_B,reply_B,parts,gap_us,rest_us\n";
    std::mt19937 gen(7319);
    auto pick=[&](int a,int b){ return std::uniform_int_distribution<int>(a,b)(gen); };
    int id=0; uint32_t key=0;
    for(int round=1;round<=15;++round){
        std::vector<string> plan(6,"normal");
        for(string name:{"upload","download","slow","burst","spare"}) plan.push_back(name);
        std::shuffle(plan.begin(),plan.end(),gen);
        int block=0;
        for(const string& name:plan) {
            ++block;
            std::this_thread::sleep_for(70ms); // reset the 50 ms activity window
            int count=name=="normal"?20:16;
            for(int j=0;j<count;++j){
                int sport=21000+(++id);
                bool archive=(name=="upload" || ((name=="normal" || name=="slow" || name=="burst") && j%2));
                int port=archive ? archive_port : name=="spare" ? spare_port : catalog_port;
                int req=archive ? pick(170,900) : pick(80,400);
                int res=archive ? pick(48,180) : pick(600,2650);
                if(name=="upload") req=pick(1,8)==1 ? pick(720,1400) : pick(4000,12000);
                if(name=="download") res=pick(1,8)==1 ? pick(2000,3450) : pick(6000,20000);
                int parts=name=="slow" ? pick(2,4) : (pick(1,10)==1 ? 2 : 1);
                int gap=parts==1 ? 0 : name=="slow" ? pick(8000,24000) : pick(900,3200);
                int rest=name=="burst" ? pick(400,1400) : pick(8000,15000);
                int c=socket(AF_INET,SOCK_STREAM,0); syscheck(c,"socket"); configure(c);
                auto src=endpoint(client_ip,sport), dst=endpoint(archive?archive_ip:catalog_ip,port);
                syscheck(bind(c,(sockaddr*)&src,sizeof src),"client bind");
                syscheck(connect(c,(sockaddr*)&dst,sizeof dst),"connect");
                Words h{htonl(req),htonl(res),htonl(key)};
                string frame(req,'x'); memcpy(frame.data(),h.data(),sizeof h);
                for(int k=0;k<parts;++k){
                    if(k) std::this_thread::sleep_for(std::chrono::microseconds(gap));
                    int start=k*req/parts;
                    transfer(c,frame.data()+start,(k+1)*req/parts-start,true);
                }
                string result(res,0); transfer(c,result.data(),res,false); expect_end(c);
                if(!archive) { memcpy(&key,result.data(),4); key=ntohl(key); }
                close(c);
                labels<<id<<','<<round<<','<<block<<','<<name<<','<<sport<<','<<port
                      <<','<<req<<','<<res<<','<<parts<<','<<gap<<','<<rest<<'\n';
                std::this_thread::sleep_for(std::chrono::microseconds(rest));
            }
        }
        labels.flush(); check(labels.good(),"Manifest write failed");
        std::cout<<"round "<<round<<", sessions "<<id<<std::endl;
    }
    labels.close(); mark("/data/done"); waitfile("/data/captured");
}
int main(int argc, char** argv) try {
    check(argc==2,"Usage: services catalog|archive|client");
    string role=argv[1];
    if(role=="client") generate();
    else if(role=="catalog" || role=="archive") serve(role=="archive");
    else throw std::runtime_error("Unknown role");
    return 0;
} catch(const std::exception& e){ std::cerr<<e.what()<<'\n'; return 1; }
