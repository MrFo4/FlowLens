#include "common.hpp"
#include <iomanip>
#include <cmath>

using Features=std::map<string,double>;
struct Node{
    int left,right;
    string name;
    double threshold,p;
};
static string num(double x,int precision=9){
    std::ostringstream s; s<<std::setprecision(precision)<<x; return s.str();
}
static string join(const std::vector<string>& parts,const string& delim){
    string out;
    for(const auto& part:parts){ if(!out.empty()) out+=delim; out+=part; }
    return out;
}
struct Match{
    std::vector<string> ids,reasons;
    void add(const string& code,const string& message){
        ids.push_back(code); reasons.push_back(code+" "+message);
    }
};
class Knowledge {
    std::vector<Node> tree;
    Features bounds;
public:
    explicit Knowledge(const string& dir){
        std::ifstream model(dir+"/tree.txt"), limits(dir+"/profile.txt");
        Node n{};
        while(model>>n.left>>n.right>>n.name>>n.threshold>>n.p) tree.push_back(n);
        string name; double x;
        while(limits>>name>>x) bounds[name]=x;
        check(!tree.empty() && model.eof() && limits.eof(),"Cannot read knowledge base");
    }
    std::pair<double,string> predict(const Features& x) const {
        int i=0;
        std::vector<string> path;
        for(size_t step=0;step<tree.size();++step){
            const auto& n=tree.at(i);
            if(n.left==-1) return {n.p,join(path," / ")+" / leaf="+std::to_string(i)};
            double v=static_cast<float>(x.at(n.name));
            bool left=v<=n.threshold;
            path.push_back(n.name+"="+num(v)+(left?" <= ":" > ")+num(n.threshold,12));
            i=left?n.left:n.right;
        }
        throw std::runtime_error("Invalid tree");
    }
    Match rules(const Features& x,const string& dst,const string& end) const {
        Match m;
        bool cat=dst==catalog_ip;
        double port=x.at("dst_port");
        auto above=[&](string code,string var,string key,string text){
            double v=x.at(var), t=bounds.at(key);
            if(v>t) m.add(code,text+" ("+var+"="+num(v)+" > "+num(t)+")");
        };
        if(port!=bounds.at(cat?"catalog_port":"archive_port"))
            m.add("R01","Порт вне профиля сервиса ("+dst+", dst_port="+num(port)+
                  ", ожидается "+num(bounds.at(cat?"catalog_port":"archive_port"))+")");
        if(cat) above("R02","data_up","cat_up","Слишком большой запрос к каталогу");
        else above("R03","data_up","arc_up","Необычный объём записи в архив");
        if(cat) above("R04","data_down","cat_down","Слишком большой ответ каталога");
        else above("R05","data_down","arc_down","Необычный размер квитанции архива");
        if(!cat) above("R06","up_ratio","arc_ratio","Запись велика по сравнению с квитанцией");
        if(cat) above("R07","down_ratio","cat_ratio","Ответ велик по сравнению с запросом");
        above("R08","duration_ms","duration","Долгое соединение");
        above("R09","write_gap_ms","pause","Длинная пауза между частями запроса");
        above("R10","segments_up","segments","Запрос разбит на много сегментов");
        above("R11","starts_50ms","rate","Много соединений клиента за 50 мс");
        if(x.at("data_up")<bounds.at("minimum"))
            m.add("R12","Неполный запрос (data_up="+num(x.at("data_up"))+
                  " < "+num(bounds.at("minimum"))+")");
        if(x.at("rst")>0) m.add("R13","Соединение сброшено (rst=1)");
        if(end=="timeout") m.add("R14","Завершение TCP не подтверждено (end_reason=timeout)");
        return m;
    }
};
static void classify(const string& data,const string& model){
    Knowledge kb(model);
    std::ifstream input(data+"/flows.csv"); check(input.good(),"Missing flows.csv");
    std::ofstream out(data+"/journal.tsv"); check(out.good(),"Cannot write journal");
    out<<"src_port\tstart_ns\tsrc_ip\tdst_ip\tdst_port\tp_anomaly\tconfidence\tml\trules\talarm"
          "\tagreement\trule_ids\texplanation\ttree_path\n";
    string row;
    std::getline(input,row); auto names=split(row);
    unsigned total=0,alarms=0;
    while(std::getline(input,row)){
        auto cells=split(row); check(cells.size()==names.size(),"Bad flow row");
        Features x; std::map<string,string> raw;
        for(size_t i=0;i<names.size();++i){
            auto& key=names[i]; raw[key]=cells[i];
            if(key=="start_ns" || key=="src_ip" || key=="dst_ip" || key=="proto" ||
               key=="end_reason" || key=="src_port") continue;
            x[key]=std::stod(cells[i]);
        }
        check(raw.at("src_ip")==client_ip && raw.at("proto")=="TCP" &&
              (raw.at("dst_ip")==catalog_ip || raw.at("dst_ip")==archive_ip),"Out of scope");
        for(int p:{catalog_port,archive_port})
            x["port_"+std::to_string(p)]=int(x.at("dst_port")==p);
        x["up_ratio"]=x.at("data_up")/std::max(1.,x.at("data_down"));
        x["down_ratio"]=x.at("data_down")/std::max(1.,x.at("data_up"));
        auto [p,path]=kb.predict(x);
        auto m=kb.rules(x,raw.at("dst_ip"),raw.at("end_reason"));
        bool r=!m.ids.empty(), ml=p>=0.5, alarm=r||ml;
        string why=r?join(m.reasons,". "):ml?"Тревога только по дереву. См. путь решения":
                                            "Правила не сработали. Дерево выбрало норму";
        string agreement=r==ml ? "agree" : r?"rules_only":"model_only";
        out<<raw.at("src_port")<<'\t'<<raw.at("start_ns")<<'\t'<<raw.at("src_ip")<<'\t'
           <<raw.at("dst_ip")<<'\t'<<raw.at("dst_port")<<'\t'<<num(p,17)<<'\t'
           <<num(std::max(p,1-p),17)<<'\t'<<ml<<'\t'<<r<<'\t'<<alarm<<'\t'
           <<agreement<<'\t'<<(r?join(m.ids,","):"-")<<'\t'<<why<<'\t'<<path<<'\n';
        ++total; alarms+=alarm;
    }
    out.close(); check(out.good() && total>0,"No decisions written");
    std::cout<<total<<" decisions, "<<alarms<<" alerts\n";
}

static void view(const string& dir,const string& filter,int limit){
    std::ifstream in(dir+"/journal.tsv");
    check(in.good(),"Cannot open journal.tsv");
    string line; std::getline(in,line); int found=0;
    while(std::getline(in,line)){
        auto v=split(line,'\t'); check(v.size()==14,"Bad journal");
        auto ids=split(v[11]);
        if(filter=="all" || (filter=="alarm" && v[9]=="1") ||
           (filter=="conflict" && v[10]!="agree") || filter==v[0] ||
           std::find(ids.begin(),ids.end(),filter)!=ids.end()){
            ++found;
            if(found>limit) continue;
            std::cout<<"\n"<<v[2]<<":"<<v[0]<<" -> "<<v[3]<<":"<<v[4]
                     <<"   "<<(v[9]=="1"?"АНОМАЛИЯ":"НОРМА")
                     <<"   P(аномалия)="<<num(std::stod(v[5]),4)
                     <<"   уверенность="<<num(std::stod(v[6]),4)<<"   "<<v[10]
                     <<"\n"<<v[12]<<"\nПуть дерева: "<<v[13]<<"\n";
        }
    }
    std::cout<<"\nНайдено: "<<found<<"\n";
}
int main(int argc,char** argv) try {
    check(argc>=3,"infer score DATA [MODEL] | infer view DATA [all|alarm|conflict|R01|src_port] [N]");
    if(string(argv[1])=="score") classify(argv[2],argc>=4?argv[3]:argv[2]);
    else if(string(argv[1])=="view") view(argv[2],argc>=4?argv[3]:"alarm",argc>=5?std::stoi(argv[4]):5);
    else throw std::runtime_error("Unknown command");
    return 0;
} catch(const std::exception& e){ std::cerr<<e.what()<<'\n'; return 1; }
