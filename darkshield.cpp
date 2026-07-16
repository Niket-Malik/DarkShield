#include <bits/stdc++.h>
using namespace std;

/*
  ╔══════════════════════════════════════════════════════════════╗
  ║   DarkShield: Secure Enterprise Password Vault System        ║
  ║         Designed for Software Companies & Integration        ║
  ╠══════════════════════════════════════════════════════════════╣
  ║  ENTERPRISE FEATURES (v4.0 NEW):                             ║
  ║  - Multi-Tenant Support (Company/Org based isolation)        ║
  ║  - Role-Based Access Control (RBAC):                         ║
  ║      SUPERADMIN → ADMIN → MANAGER → EMPLOYEE                 ║
  ║  - Full Audit Log with timestamps (who did what, when)       ║
  ║  - Password History (last 5) — blocks reuse                  ║
  ║  - Rainbow Table simulation (common hash precomputation)     ║
  ║  - Forced password change on weak detection                  ║
  ║  - Password expiry policy (90-day enforcement)               ║
  ║  - Session tokens with timeout                               ║
  ║  - Failed login lockout (5 attempts → 30s lockout)           ║
  ║  - Entropy & advanced analysis — ADMIN ONLY                  ║
  ║  - Password complexity policy per organization               ║
  ║  - Bulk user import simulation                               ║
  ║  - Export audit report to file                               ║
  ║                                                              ║
  ║  CP CONCEPTS USED:                                           ║
  ║  - Sieve of Eratosthenes (prime salt)                        ║
  ║  - Polynomial Rolling Hash (double + triple)                 ║
  ║  - DSU / Union-Find (password cluster detection)             ║
  ║  - Prefix Array + LCP (similarity analysis)                  ║
  ║  - Frequency Array (char distribution)                       ║
  ║  - Binary Search (hash lookup)                               ║
  ║  - Rainbow Table (precomputed hash attack simulation)        ║
  ║  - Modular Arithmetic (hash chaining)                        ║
  ║  - XOR Bit Manipulation (vault file encryption)              ║
  ║  - Key Stretching via bit rotation + mixing                  ║
  ╚══════════════════════════════════════════════════════════════╝
*/

// ============================================================
//  CONSTANTS
// ============================================================
const string DATA_FILE       = "ds_enterprise.dat";
const string AUDIT_FILE      = "ds_audit.log";
const string SUPERADMIN_USER = "superadmin";
const string SUPERADMIN_PASS = "SuperAdmin@DarkShield#2024!";
const int    MAX_LOGIN_TRIES = 5;
const int    LOCKOUT_SECONDS = 30;
const int    SESSION_TIMEOUT = 900;
const int    PASSWORD_EXPIRY_DAYS = 90;
const int    HISTORY_DEPTH   = 5;

// ============================================================
//  FLUSH HELPER — har prompt ke baad call karo
//  Python UI stdout se read karta hai; bina flush ke
//  prompt display nahi hota jab tak newline na aaye.
// ============================================================
inline void flushOut() {
    cout.flush();
}

// ============================================================
//  INPUT HELPERS
//  saari cin >> / getline calls yahan centralise hain
//  taaki cin ka state consistent rahe.
// ============================================================

// Ek word/token padhta hai; leading whitespace skip karta hai
static string readToken() {
    string s;
    cin >> s;
    return s;
}

// Poori line padhta hai; pehle leftover '\n' skip karta hai
static string readLine() {
    string s;
    // leftover newline ko consume karo
    if (cin.peek() == '\n') cin.ignore();
    getline(cin, s);
    return s;
}

// int padhta hai
static int readInt() {
    int v = 0;
    cin >> v;
    return v;
}

// bool (0/1) padhta hai
static bool readBool() {
    int v = 0;
    cin >> v;
    return v != 0;
}

// ============================================================
//  XOR VAULT ENCRYPTION ENGINE
// ============================================================
class VaultEncryption {
    static const uint32_t MAGIC = 0x5AF3C20B;
    static const uint8_t PRIMES[8];

    static vector<uint8_t> stretchKey(const string& key) {
        if(key.empty()) return vector<uint8_t>(256, 0xAB);
        vector<uint8_t> ks(256);
        for(int i = 0; i < 256; i++)
            ks[i] = (uint8_t)key[i % key.size()];
        for(int i = 0; i < 256; i++)
            ks[i] ^= PRIMES[i % 8];
        for(int i = 0; i < 256; i++){
            int rot = i % 7;
            if(rot > 0)
                ks[i] = (uint8_t)((ks[i] << rot) | (ks[i] >> (8 - rot)));
        }
        for(int i = 1; i < 256; i++)
            ks[i] ^= ks[i-1];
        for(int i = 254; i >= 0; i--)
            ks[i] ^= ks[i+1];
        return ks;
    }

    static vector<uint8_t> xorCipher(const vector<uint8_t>& data,
                                      const vector<uint8_t>& ks) {
        vector<uint8_t> out(data.size());
        for(size_t i = 0; i < data.size(); i++)
            out[i] = data[i] ^ ks[i % 256];
        return out;
    }

    static string toHex(const vector<uint8_t>& v) {
        static const char* h = "0123456789ABCDEF";
        string s; s.reserve(v.size()*2);
        for(uint8_t b : v){ s += h[b>>4]; s += h[b&0xF]; }
        return s;
    }
    static vector<uint8_t> fromHex(const string& s) {
        vector<uint8_t> v;
        v.reserve(s.size()/2);
        for(size_t i = 0; i+1 < s.size(); i += 2){
            auto hexVal = [](char c) -> uint8_t {
                if(c>='0'&&c<='9') return c-'0';
                if(c>='A'&&c<='F') return 10+(c-'A');
                if(c>='a'&&c<='f') return 10+(c-'a');
                return 0;
            };
            v.push_back((hexVal(s[i])<<4)|hexVal(s[i+1]));
        }
        return v;
    }

public:
    static bool encryptToFile(const string& filename,
                               const string& plaintext,
                               const string& key) {
        vector<uint8_t> ks = stretchKey(key);
        vector<uint8_t> raw;
        raw.push_back( MAGIC        & 0xFF);
        raw.push_back((MAGIC >>  8) & 0xFF);
        raw.push_back((MAGIC >> 16) & 0xFF);
        raw.push_back((MAGIC >> 24) & 0xFF);
        for(char c : plaintext) raw.push_back((uint8_t)c);
        vector<uint8_t> cipher = xorCipher(raw, ks);
        string hexStr = toHex(cipher);
        ofstream f(filename);
        if(!f) return false;
        f << hexStr;
        return true;
    }

    static string decryptFromFile(const string& filename,
                                   const string& key) {
        ifstream f(filename);
        if(!f) return "";
        string hexStr; f >> hexStr;
        if(hexStr.empty()) return "";
        vector<uint8_t> ks     = stretchKey(key);
        vector<uint8_t> cipher = fromHex(hexStr);
        vector<uint8_t> raw    = xorCipher(cipher, ks);
        if(raw.size() < 4) return "";
        uint32_t gotMagic =  (uint32_t)raw[0]
                           | ((uint32_t)raw[1] <<  8)
                           | ((uint32_t)raw[2] << 16)
                           | ((uint32_t)raw[3] << 24);
        if(gotMagic != MAGIC) return "";
        return string(raw.begin()+4, raw.end());
    }

    static void showRawFileSample(const string& filename) {
        ifstream f(filename);
        if(!f){ cout<<"  File not found.\n"; return; }
        string hex; f >> hex;
        cout<<"\033[1;33m  Raw file content (first 80 chars) — looks like garbage:\033[0m\n";
        cout<<"  "<<hex.substr(0, min((int)hex.size(), 80))<<"...\n";
    }
};

const uint8_t VaultEncryption::PRIMES[8] = {
    0x17, 0x53, 0x97, 0xC3, 0x3B, 0x71, 0xAD, 0xE9
};

// ============================================================
//  GLOBAL VAULT KEY
// ============================================================
string g_vaultKey = "";

// ============================================================
//  ENUMS
// ============================================================
enum class Role { SUPERADMIN=0, ADMIN=1, MANAGER=2, EMPLOYEE=3 };

string roleToStr(Role r) {
    switch(r){
        case Role::SUPERADMIN: return "SUPERADMIN";
        case Role::ADMIN:      return "ADMIN";
        case Role::MANAGER:    return "MANAGER";
        case Role::EMPLOYEE:   return "EMPLOYEE";
    }
    return "UNKNOWN";
}

Role strToRole(const string& s) {
    if(s=="SUPERADMIN") return Role::SUPERADMIN;
    if(s=="ADMIN")      return Role::ADMIN;
    if(s=="MANAGER")    return Role::MANAGER;
    return Role::EMPLOYEE;
}

// ============================================================
//  UTILITY
// ============================================================
void printColor(const string& msg, const string& color) {
    if      (color=="red")     cout<<"\033[1;31m"<<msg<<"\033[0m";
    else if (color=="green")   cout<<"\033[1;32m"<<msg<<"\033[0m";
    else if (color=="yellow")  cout<<"\033[1;33m"<<msg<<"\033[0m";
    else if (color=="cyan")    cout<<"\033[1;36m"<<msg<<"\033[0m";
    else if (color=="magenta") cout<<"\033[1;35m"<<msg<<"\033[0m";
    else if (color=="blue")    cout<<"\033[1;34m"<<msg<<"\033[0m";
    else if (color=="bold")    cout<<"\033[1m"<<msg<<"\033[0m";
    else                       cout<<msg;
    flushOut();
}

void printSeparator(char ch='=', int w=60) {
    cout<<string(w,ch)<<"\n";
    flushOut();
}

string getCurrentTimestamp() {
    time_t now = time(nullptr);
    char buf[32];
    strftime(buf, sizeof(buf), "%Y-%m-%d %H:%M:%S", localtime(&now));
    return string(buf);
}

// ============================================================
//  AUDIT LOGGER
// ============================================================
class AuditLogger {
    struct LogEntry {
        string timestamp, org, actor, action, target, detail;
    };
    vector<LogEntry> logs;
public:
    void log(const string& org, const string& actor,
             const string& action, const string& target="", const string& detail="") {
        LogEntry e;
        e.timestamp = getCurrentTimestamp();
        e.org    = org.empty()    ? "SYSTEM" : org;
        e.actor  = actor.empty()  ? "system" : actor;
        e.action = action;
        e.target = target;
        e.detail = detail;
        logs.push_back(e);
        ofstream f(AUDIT_FILE, ios::app);
        if(f) f<<"["<<e.timestamp<<"] ORG="<<e.org<<" | ACTOR="<<e.actor
                <<" | ACTION="<<e.action<<" | TARGET="<<e.target
                <<" | "<<e.detail<<"\n";
    }
    void printLogs(const string& filterOrg="", int last=50) {
        printSeparator('=',60);
        printColor("  AUDIT LOG\n","cyan");
        printSeparator('-',60);
        int shown=0;
        for(int i=(int)logs.size()-1;i>=0&&shown<last;i--){
            auto&e=logs[i];
            if(!filterOrg.empty()&&e.org!=filterOrg&&filterOrg!="ALL") continue;
            cout<<"  ["<<e.timestamp<<"] ";
            printColor(e.actor,"bold");
            cout<<" ("<<e.org<<") -> ";
            printColor(e.action,"yellow");
            if(!e.target.empty()) cout<<" ["<<e.target<<"]";
            if(!e.detail.empty()) cout<<" : "<<e.detail;
            cout<<"\n";
            shown++;
        }
        if(shown==0) printColor("  No audit entries found.\n","yellow");
        printSeparator('=',60);
    }
    void exportToFile(const string& org) {
        string fname = "audit_export_"+org+"_"+to_string(time(nullptr))+".txt";
        ofstream f(fname);
        if(!f){printColor("  Cannot write export file.\n","red");return;}
        f<<"DarkShield — Audit Export\n";
        f<<"Organization: "<<org<<"\n";
        f<<"Exported at : "<<getCurrentTimestamp()<<"\n";
        f<<string(60,'=')<<"\n";
        for(auto&e:logs){
            if(!org.empty()&&e.org!=org&&org!="ALL") continue;
            f<<"["<<e.timestamp<<"] "<<e.actor<<" ("<<e.org<<") -> "
             <<e.action<<" ["<<e.target<<"] : "<<e.detail<<"\n";
        }
        printColor("  Audit exported to: "+fname+"\n","green");
    }
    int totalLogs() { return (int)logs.size(); }
};

// ============================================================
//  CLASS: PrimeGenerator — Sieve of Eratosthenes
// ============================================================
class PrimeGenerator {
    vector<int> primes;
public:
    void sieve(int n) {
        vector<bool> ip(n+1,true); ip[0]=ip[1]=false;
        for(int i=2;(long long)i*i<=n;i++)
            if(ip[i]) for(int j=i*i;j<=n;j+=i) ip[j]=false;
        for(int i=2;i<=n;i++) if(ip[i]) primes.push_back(i);
    }
    int getRandomPrime() {
        if(primes.empty()) return 101;
        srand((unsigned)time(nullptr)^(unsigned)clock());
        return primes[rand()%primes.size()];
    }
    vector<int> getKDistinct(int k) {
        if(primes.empty()) return {101,103,107};
        vector<int> s; set<int> c;
        srand((unsigned)time(nullptr));
        while((int)s.size()<k){
            int idx=rand()%primes.size();
            if(!c.count(primes[idx])){c.insert(primes[idx]);s.push_back(primes[idx]);}
        }
        return s;
    }
    bool isPrime(int n){if(n<2)return false;return binary_search(primes.begin(),primes.end(),n);}
    int total(){return (int)primes.size();}
};

// ============================================================
//  CLASS: HashEngine
// ============================================================
class HashEngine {
public:
    static const long long MOD1=1000000007LL,MOD2=998244353LL,BASE=31LL,BASE2=37LL;

    long long hashStr(const string& s) {
        long long h=0;
        for(char c:s) h=(h*BASE+c)%MOD1;
        return h;
    }
    long long doubleHash(const string& pw, int salt) {
        string s1=pw+to_string(salt);
        long long h1=0; for(char c:s1) h1=(h1*BASE+c)%MOD1;
        string s2=pw+to_string(salt*37+101);
        long long h2=0; for(char c:s2) h2=(h2*BASE2+c)%MOD2;
        return (h1*1000000009LL+h2)%MOD1;
    }
    long long tripleHash(const string& pw, vector<int>& salts) {
        long long r=0;
        for(int i=0;i<(int)salts.size()&&i<3;i++){
            string s=pw+to_string(salts[i]);
            long long h=0; for(char c:s) h=(h*BASE+c)%MOD1;
            r=(r*1000000009LL+h)%MOD1;
        }
        return r;
    }
    vector<long long> prefixHashArray(const string& s) {
        int n=s.size(); vector<long long> ph(n+1,0);
        for(int i=0;i<n;i++) ph[i+1]=(ph[i]*BASE+s[i])%MOD1;
        return ph;
    }
};

// ============================================================
//  CLASS: RainbowTable
// ============================================================
class RainbowTable {
    unordered_map<long long,string> table;
    HashEngine he;
    vector<string> commonPasswords = {
        "123456","password","123456789","qwerty","abc123","password123",
        "admin","welcome","letmein","monkey","12345678","superman","iloveyou",
        "1234567","sunshine","master","dragon","pass","hello","shadow",
        "123123","football","baseball","ninja","mustang","access","696969",
        "batman","trustno1","michael","hunter","passw0rd","p@ssword",
        "P@ssword1","Admin@123","Company@1","Welcome1","Test@1234",
        "Qwerty@123","Password@1","Summer2024","Winter2024","Spring2024",
        "January1","February2","March2023","April2024","password1!",
        "qwerty123","abc@123","admin@123","root@123","user@123",
        "12345678","111111","1234567890","000000","987654321","1q2w3e4r"
    };
public:
    void buildTable() {
        for(auto& pw : commonPasswords) {
            long long h = he.doubleHash(pw, 0);
            table[h] = pw;
            for(int salt : {1,2,3,100,1000}) {
                long long h2 = he.doubleHash(pw, salt);
                table[h2] = pw;
            }
        }
    }
    string lookup(long long hash) {
        auto it = table.find(hash);
        if(it != table.end()) return it->second;
        return "";
    }
    bool isInRainbowTable(const string& pw) {
        for(auto& p : commonPasswords)
            if(p == pw) return true;
        return false;
    }
    int tableSize() { return (int)table.size(); }
    void simulateAttack(long long targetHash, const string& site) {
        printSeparator('-',50);
        printColor("  RAINBOW TABLE ATTACK SIMULATION\n","red");
        cout<<"  Target Site : "<<site<<"\n";
        cout<<"  Target Hash : "<<targetHash<<"\n";
        cout<<"  Checking "<<commonPasswords.size()<<" common passwords...\n\n";
        string found = lookup(targetHash);
        if(!found.empty()) {
            printColor("  [!] CRACKED! Password found: ","red");
            printColor(found+"\n","red");
            printColor("  This password is DANGEROUSLY WEAK.\n","red");
            printColor("  ACTION REQUIRED: Force password change!\n","red");
        } else {
            printColor("  [OK] Not found in rainbow table.\n","green");
            printColor("  Password appears to be sufficiently complex.\n","green");
        }
        printSeparator('-',50);
    }
};

// ============================================================
//  CLASS: SecurityAnalyzer
// ============================================================
class SecurityAnalyzer {
public:
    string checkStrength(const string& pw) {
        if(pw.length()<6) return "Very Weak";
        bool hU=false,hL=false,hD=false,hS=false;
        for(char c:pw){
            if(isupper(c))hU=true; else if(islower(c))hL=true;
            else if(isdigit(c))hD=true; else hS=true;
        }
        int sc=0;
        if(pw.length()>=16)sc+=3;
        else if(pw.length()>=12)sc+=2;
        else if(pw.length()>=8)sc+=1;
        if(hU)sc++;if(hL)sc++;if(hD)sc++;if(hS)sc++;
        for(int i=0;i+2<(int)pw.size();i++)
            if(pw[i+1]==pw[i]+1&&pw[i+2]==pw[i]+2){sc--;break;}
        if(sc<=2)return "Very Weak";
        if(sc<=4)return "Weak";
        if(sc<=6)return "Moderate";
        if(sc<=7)return "Strong";
        return "Very Strong";
    }
    bool isWeak(const string& pw) {
        string s=checkStrength(pw);
        return (s=="Very Weak"||s=="Weak");
    }
    double entropy(const string& pw) {
        int ch=0; bool u=false,l=false,d=false,s=false;
        for(char c:pw){if(isupper(c))u=true;else if(islower(c))l=true;else if(isdigit(c))d=true;else s=true;}
        if(u)ch+=26;if(l)ch+=26;if(d)ch+=10;if(s)ch+=32;
        if(ch==0)return 0.0;
        return pw.length()*log2((double)ch);
    }
    string bruteForceETA(const string& pw) {
        double sec=pow(2.0,entropy(pw))/1e9;
        if(sec<1)        return "Instant";
        if(sec<60)       return to_string((int)sec)+" seconds";
        if(sec<3600)     return to_string((int)(sec/60))+" minutes";
        if(sec<86400)    return to_string((int)(sec/3600))+" hours";
        if(sec<31536000) return to_string((int)(sec/86400))+" days";
        return to_string((int)(sec/31536000))+" years";
    }
    void adminStrengthReport(const string& pw, const string& site="") {
        printSeparator('-',50);
        if(!site.empty()) printColor("  Site: "+site+"\n","bold");
        printColor("  [ADMIN] Full Password Analysis\n","magenta");
        bool hU=any_of(pw.begin(),pw.end(),::isupper);
        bool hL=any_of(pw.begin(),pw.end(),::islower);
        bool hD=any_of(pw.begin(),pw.end(),::isdigit);
        bool hS=any_of(pw.begin(),pw.end(),[](char c){return !isalnum(c);});
        cout<<"  Length      : "<<pw.length()<<" chars\n";
        auto yn=[](bool v)->string{return v?"YES":"NO";};
        cout<<"  Uppercase   : "<<yn(hU)<<"\n";
        cout<<"  Lowercase   : "<<yn(hL)<<"\n";
        cout<<"  Digits      : "<<yn(hD)<<"\n";
        cout<<"  Special     : "<<yn(hS)<<"\n";
        cout<<"  Entropy     : "<<fixed<<setprecision(2)<<entropy(pw)<<" bits\n";
        cout<<"  BruteForce  : "<<bruteForceETA(pw)<<"\n";
        string st=checkStrength(pw);
        cout<<"  Strength    : ";
        if(st=="Very Weak"||st=="Weak") printColor(st+"\n","red");
        else if(st=="Moderate")         printColor(st+"\n","yellow");
        else                            printColor(st+"\n","green");
        int freq[128]={};
        for(char c:pw) freq[(int)c]++;
        cout<<"  Top Chars   : ";
        vector<pair<int,char>> cf;
        for(int i=32;i<128;i++) if(freq[i]>0) cf.push_back({freq[i],(char)i});
        sort(cf.rbegin(),cf.rend());
        int shown=0;
        for(auto& p : cf){int cnt = p.first; char ch = p.second; if(shown++>=4)break;cout<<"'"<<ch<<"'x"<<cnt<<" ";}
        cout<<"\n";
        flushOut();
        printSeparator('-',50);
    }
    void userStrengthReport(const string& pw) {
        string st=checkStrength(pw);
        cout<<"  Strength : ";
        if(st=="Very Weak"||st=="Weak") printColor(st+"\n","red");
        else if(st=="Moderate")         printColor(st+"\n","yellow");
        else                            printColor(st+"\n","green");
    }
    vector<string> policyViolations(const string& pw, int minLen=8,
                                    bool needUpper=true, bool needDigit=true, bool needSpecial=true) {
        vector<string> v;
        if((int)pw.length()<minLen)
            v.push_back("Too short (min "+to_string(minLen)+" chars)");
        if(needUpper&&!any_of(pw.begin(),pw.end(),::isupper))
            v.push_back("Must contain uppercase letter");
        if(needDigit&&!any_of(pw.begin(),pw.end(),::isdigit))
            v.push_back("Must contain a digit");
        if(needSpecial&&!any_of(pw.begin(),pw.end(),[](char c){return !isalnum(c);}))
            v.push_back("Must contain special character (!@#$%^&*)");
        return v;
    }
};

// ============================================================
//  CLASS: PrefixSimilarityAnalyzer
// ============================================================
class PrefixSimilarityAnalyzer {
public:
    int lcp(const string& a,const string& b){
        int len=min(a.size(),b.size()),r=0;
        while(r<len&&a[r]==b[r])r++;return r;
    }
    double score(const string& a,const string& b){
        if(a.empty()||b.empty())return 0.0;
        return (double)lcp(a,b)/max(a.size(),b.size());
    }
    bool tooSimilar(const string& np,const vector<string>& hist,double thresh=0.6){
        for(auto&p:hist) if(score(np,p)>=thresh)return true;
        return false;
    }
};

// ============================================================
//  CLASS: DSU
// ============================================================
class DSU {
    vector<int> parent,rankArr;
public:
    DSU(int n):parent(n),rankArr(n,0){for(int i=0;i<n;i++)parent[i]=i;}
    int find(int x){if(parent[x]!=x)parent[x]=find(parent[x]);return parent[x];}
    void unite(int x,int y){
        x=find(x);y=find(y);if(x==y)return;
        if(rankArr[x]<rankArr[y])swap(x,y);
        parent[y]=x;if(rankArr[x]==rankArr[y])rankArr[x]++;
    }
};

// ============================================================
//  DATA STRUCTURES
// ============================================================
struct PasswordEntry {
    string site;
    long long hash;
    int salt;
    string strength;
    string prefix8;
    string addedAt;
    string expiresAt;
    bool forceChange;
};

struct UserRecord {
    string username;
    string org;
    Role role;
    long long masterHash;
    int masterSalt;
    string createdAt;
    string lastLogin;
    int failedAttempts;
    time_t lockedUntil;
    vector<PasswordEntry> accounts;
    vector<long long> passwordHistory;
    vector<string> prefixes;
    bool active;
    bool forceChange;
};

struct Organization {
    string name;
    string displayName;
    int minPasswordLen;
    bool requireUpper;
    bool requireDigit;
    bool requireSpecial;
    int passwordExpiryDays;
    string createdAt;
};

// ============================================================
//  GLOBAL STORE
// ============================================================
map<string, UserRecord>   allUsers;
map<string, Organization> allOrgs;
AuditLogger               auditLog;

// ============================================================
//  FILE I/O
// ============================================================
void saveAllData() {
    ostringstream oss;
    for(auto& p : allOrgs){
        auto& oname = p.first;
        auto& org = p.second;
        oss<<"ORG:"<<oname<<"|"<<org.displayName<<"|"<<org.minPasswordLen
           <<"|"<<org.requireUpper<<"|"<<org.requireDigit<<"|"<<org.requireSpecial
           <<"|"<<org.passwordExpiryDays<<"|"<<org.createdAt<<"\n";
    }
    for(auto& p : allUsers){
        auto& uname = p.first;
        auto& u = p.second;
        oss<<"USER:"<<u.username<<"|"<<u.org<<"|"<<roleToStr(u.role)
           <<"|"<<u.masterHash<<"|"<<u.masterSalt
           <<"|"<<u.createdAt<<"|"<<u.lastLogin<<"|"<<u.failedAttempts
           <<"|"<<(int)u.active<<"\n";
        oss<<"HIST:";
        for(int i=0;i<(int)u.passwordHistory.size();i++){
            if(i)oss<<",";
            oss<<u.passwordHistory[i];
        }
        oss<<"\n";
        for(auto&e:u.accounts){
            oss<<"SITE:"<<e.site<<"|"<<e.hash<<"|"<<e.salt<<"|"<<e.strength
               <<"|"<<e.prefix8<<"|"<<e.addedAt<<"|"<<e.expiresAt<<"|"<<e.forceChange<<"\n";
        }
        oss<<"END\n";
    }
    string plaintext = oss.str();
    if(!g_vaultKey.empty()){
        bool ok = VaultEncryption::encryptToFile(DATA_FILE, plaintext, g_vaultKey);
        if(!ok) printColor("  [ERROR] Cannot save encrypted data.\n","red");
    } else {
        ofstream f(DATA_FILE);
        if(!f){printColor("  [ERROR] Cannot save data.\n","red");return;}
        f << plaintext;
        f.close();
        printColor("  [WARN] Vault key not set — file saved UNENCRYPTED!\n","yellow");
    }
}

void loadAllData() {
    string content = "";
    if(!g_vaultKey.empty()){
        content = VaultEncryption::decryptFromFile(DATA_FILE, g_vaultKey);
        if(content.empty()){
            ifstream check(DATA_FILE);
            if(check.good()){
                printColor("  [ERROR] Wrong vault key! Cannot decrypt data file.\n","red");
                printColor("  [ERROR] Application will exit to protect data.\n","red");
                exit(1);
            }
            return;
        }
    } else {
        ifstream f(DATA_FILE);
        if(!f) return;
        ostringstream oss; oss << f.rdbuf();
        content = oss.str();
        bool looksEncrypted = !content.empty() &&
            content.find_first_not_of("0123456789ABCDEFabcdef \n\r") == string::npos
            && content.size() > 10;
        if(looksEncrypted){
            printColor("  [ERROR] Data file appears encrypted but no vault key provided!\n","red");
            printColor("  [ERROR] Please restart and enter the correct vault key.\n","red");
            exit(1);
        }
    }

    istringstream stream(content);
    string line, cu = "";
    while(getline(stream, line)){
        if(line.rfind("ORG:",0)==0){
            string r=line.substr(4);
            vector<string> p; size_t pos=0,found;
            while((found=r.find('|',pos))!=string::npos){p.push_back(r.substr(pos,found-pos));pos=found+1;}
            p.push_back(r.substr(pos));
            if(p.size()<8)continue;
            Organization org;
            org.name=p[0];org.displayName=p[1];
            org.minPasswordLen=stoi(p[2]);
            org.requireUpper=(p[3]=="1");org.requireDigit=(p[4]=="1");org.requireSpecial=(p[5]=="1");
            org.passwordExpiryDays=stoi(p[6]);org.createdAt=p[7];
            allOrgs[org.name]=org;
        } else if(line.rfind("USER:",0)==0){
            string r=line.substr(5);
            vector<string> p; size_t pos=0,found;
            while((found=r.find('|',pos))!=string::npos){p.push_back(r.substr(pos,found-pos));pos=found+1;}
            p.push_back(r.substr(pos));
            if(p.size()<9)continue;
            UserRecord u;
            u.username=p[0];u.org=p[1];u.role=strToRole(p[2]);
            u.masterHash=stoll(p[3]);u.masterSalt=stoi(p[4]);
            u.createdAt=p[5];u.lastLogin=p[6];
            u.failedAttempts=stoi(p[7]);u.active=(p[8]=="1");
            u.lockedUntil=0;u.forceChange=false;
            cu=u.username;
            allUsers[cu]=u;
        } else if(line.rfind("HIST:",0)==0&&!cu.empty()){
            string r=line.substr(5);
            if(r.empty())continue;
            size_t pos=0,found;
            while((found=r.find(',',pos))!=string::npos){
                allUsers[cu].passwordHistory.push_back(stoll(r.substr(pos,found-pos)));
                pos=found+1;
            }
            allUsers[cu].passwordHistory.push_back(stoll(r.substr(pos)));
        } else if(line.rfind("SITE:",0)==0&&!cu.empty()){
            string r=line.substr(5);
            vector<string> p; size_t pos=0,found;
            while((found=r.find('|',pos))!=string::npos){p.push_back(r.substr(pos,found-pos));pos=found+1;}
            p.push_back(r.substr(pos));
            if(p.size()<8)continue;
            PasswordEntry e;
            e.site=p[0];e.hash=stoll(p[1]);e.salt=stoi(p[2]);
            e.strength=p[3];e.prefix8=p[4];e.addedAt=p[5];
            e.expiresAt=p[6];e.forceChange=(p[7]=="1");
            allUsers[cu].accounts.push_back(e);
            allUsers[cu].prefixes.push_back(e.prefix8.substr(0,min((int)e.prefix8.size(),4)));
        } else if(line=="END"){
            cu="";
        }
    }
}

// ============================================================
//  GLOBAL ENGINE OBJECTS
// ============================================================
PrimeGenerator           primeGen;
HashEngine               hashEngine;
SecurityAnalyzer         secAnalyzer;
PrefixSimilarityAnalyzer prefixChecker;
RainbowTable             rainbowTable;

// ============================================================
//  PASSWORD INPUT
//  FIX: getline use karo taaki spaces wale passwords bhi chale.
//       Prompt ke baad flush zaroor karo.
// ============================================================
string getPassword(const string& prompt) {
    cout << prompt;
    flushOut();
    // cin >> sirf whitespace tak padhta hai — password mein spaces nahi
    // hote usually, lekin getline safer hai aur Python UI ke saath
    // consistent rahega.
    string pw;
    if(cin.peek() == '\n') cin.ignore();
    getline(cin, pw);
    return pw;
}

// ============================================================
//  FORWARD DECLARATIONS
// ============================================================
void forcePasswordChange(UserRecord& u);

// ============================================================
//  PASSWORD CHANGE WITH HISTORY CHECK
// ============================================================
void forcePasswordChange(UserRecord& u) {
    printColor("\n  [REQUIRED] You must change your password.\n","red");
    auto& org = allOrgs.count(u.org) ? allOrgs[u.org] : allOrgs["default"];
    while(true){
        string np = getPassword("  New Password : ");
        string np2= getPassword("  Confirm      : ");
        if(np!=np2){printColor("  Passwords do not match.\n","red");continue;}

        auto viol = secAnalyzer.policyViolations(np,
            org.minPasswordLen, org.requireUpper, org.requireDigit, org.requireSpecial);
        if(!viol.empty()){
            printColor("  Policy violations:\n","red");
            for(auto&v:viol) cout<<"    - "<<v<<"\n";
            continue;
        }
        if(rainbowTable.isInRainbowTable(np)){
            printColor("  This password is in rainbow table (commonly known). Choose another.\n","red");
            continue;
        }
        int newSalt = primeGen.getRandomPrime();
        long long newHash = hashEngine.doubleHash(np, newSalt);
        bool reused=false;
        for(auto h:u.passwordHistory){
            if(h==newHash){reused=true;break;}
        }
        if(reused){
            printColor("  Cannot reuse last "+to_string(HISTORY_DEPTH)+" passwords.\n","red");
            continue;
        }
        u.passwordHistory.push_back(u.masterHash);
        if((int)u.passwordHistory.size()>HISTORY_DEPTH) u.passwordHistory.erase(u.passwordHistory.begin());
        u.masterHash=newHash; u.masterSalt=newSalt;
        u.forceChange=false;
        saveAllData();
        auditLog.log(u.org,u.username,"PASSWORD_CHANGED","MASTER","Force-change completed");
        printColor("  Password changed successfully!\n","green");
        break;
    }
}

// ============================================================
//  CLASS: DarkShieldVault — Main Application
// ============================================================
class DarkShieldVault {

    bool isReserved(const string& u){
        string low=u; transform(low.begin(),low.end(),low.begin(),::tolower);
        return low=="superadmin";
    }

    void ensureDefaultOrg(){
        if(!allOrgs.count("default")){
            Organization o;
            o.name="default";o.displayName="Default Organization";
            o.minPasswordLen=8;o.requireUpper=true;o.requireDigit=true;o.requireSpecial=true;
            o.passwordExpiryDays=PASSWORD_EXPIRY_DAYS;o.createdAt=getCurrentTimestamp();
            allOrgs["default"]=o;
        }
    }

    bool canAccess(Role actor, Role target){
        return (int)actor <= (int)target;
    }

    // ----------------------------------------------------------------
    //  PROMPT HELPER — choice prompt ke saath flush
    // ----------------------------------------------------------------
    int readChoice(const string& colorStr="bold") {
        printColor("  Enter choice: ", colorStr);
        flushOut();
        int c = readInt();
        cout << "\n";
        flushOut();
        return c;
    }

    // ----------------------------------------------------------------
    //  SUPERADMIN / ADMIN FEATURES
    // ----------------------------------------------------------------

    void createOrganization(const string& actorOrg, const string& actor) {
        printSeparator('-',50);
        printColor("  CREATE ORGANIZATION\n","magenta");
        string oname,odisp;
        cout<<"  Org ID (no spaces): "; flushOut(); oname = readToken();
        if(allOrgs.count(oname)){printColor("  Org already exists.\n","red");return;}
        cout<<"  Display Name      : "; flushOut(); odisp = readLine();
        cout<<"  Min Password Len  : "; flushOut(); int minLen = readInt();
        cout<<"  Require Uppercase (1/0): "; flushOut(); bool reqU = readBool();
        cout<<"  Require Digit     (1/0): "; flushOut(); bool reqD = readBool();
        cout<<"  Require Special   (1/0): "; flushOut(); bool reqS = readBool();
        cout<<"  Password Expiry Days   : "; flushOut(); int expiryDays = readInt();
        Organization org;
        org.name=oname;org.displayName=odisp;
        org.minPasswordLen=minLen;org.requireUpper=reqU;
        org.requireDigit=reqD;org.requireSpecial=reqS;
        org.passwordExpiryDays=expiryDays;
        org.createdAt=getCurrentTimestamp();
        allOrgs[oname]=org;
        saveAllData();
        auditLog.log(actorOrg,actor,"ORG_CREATED",oname,"New org: "+odisp);
        printColor("  Organization '"+oname+"' created.\n","green");
    }

    void listOrganizations() {
        printSeparator('-',60);
        printColor("  ALL ORGANIZATIONS\n","magenta");
        printSeparator('-',60);
        if(allOrgs.empty()){printColor("  None.\n","yellow");return;}
        cout<<left<<setw(20)<<"Org ID"<<setw(25)<<"Display Name"
            <<setw(8)<<"MinLen"<<setw(10)<<"Expiry"<<"\n";
        printSeparator('-',60);
        for(auto& p : allOrgs){
            auto& n = p.first;
            auto& o = p.second;
            cout<<setw(20)<<n<<setw(25)<<o.displayName
                <<setw(8)<<o.minPasswordLen<<setw(10)<<o.passwordExpiryDays<<"\n";
        }
        printSeparator('-',60);
    }

    void createUser(const string& actorOrg, const string& actor, Role actorRole) {
        printSeparator('-',50);
        printColor("  CREATE USER\n","magenta");
        cout<<"  Username    : "; flushOut(); string uname = readToken();
        if(isReserved(uname)){printColor("  Reserved username.\n","red");return;}
        if(allUsers.count(uname)){printColor("  Username exists.\n","red");return;}
        cout<<"  Organization: "; flushOut(); string org = readToken();
        if(!allOrgs.count(org)){printColor("  Org not found.\n","red");return;}
        cout<<"  Role (ADMIN/MANAGER/EMPLOYEE): "; flushOut(); string roleStr = readToken();
        Role r=strToRole(roleStr);
        if((int)r<=(int)actorRole&&actorRole!=Role::SUPERADMIN){
            printColor("  Cannot create user with same or higher role.\n","red");return;
        }
        string pw = getPassword("  Password    : ");
        auto& orgRef=allOrgs[org];
        auto viol=secAnalyzer.policyViolations(pw,orgRef.minPasswordLen,
                    orgRef.requireUpper,orgRef.requireDigit,orgRef.requireSpecial);
        if(!viol.empty()){
            printColor("  Policy violations:\n","red");
            for(auto&v:viol)cout<<"    - "<<v<<"\n";
            return;
        }
        if(rainbowTable.isInRainbowTable(pw)){
            printColor("  Password found in rainbow table. Choose stronger.\n","red");
            return;
        }
        int salt=primeGen.getRandomPrime();
        long long h=hashEngine.doubleHash(pw,salt);
        UserRecord u;
        u.username=uname;u.org=org;u.role=r;
        u.masterHash=h;u.masterSalt=salt;
        u.createdAt=getCurrentTimestamp();u.lastLogin="Never";
        u.failedAttempts=0;u.lockedUntil=0;u.active=true;
        u.forceChange=false;
        u.passwordHistory.push_back(h);
        allUsers[uname]=u;
        saveAllData();
        auditLog.log(actorOrg,actor,"USER_CREATED",uname,"Role="+roleStr+" Org="+org);
        printColor("  User '"+uname+"' created.\n","green");
        secAnalyzer.adminStrengthReport(pw);
    }

    void listUsers(const string& filterOrg="") {
        printSeparator('-',70);
        printColor("  USER LIST"+(filterOrg.empty()?"":" [Org: "+filterOrg+"]")+"\n","magenta");
        printSeparator('-',70);
        cout<<left<<setw(20)<<"Username"<<setw(15)<<"Org"<<setw(14)<<"Role"
            <<setw(10)<<"Active"<<setw(12)<<"Sites"<<"Last Login\n";
        printSeparator('-',70);
        int cnt=0;
        for(auto& p : allUsers){
            auto& u = p.first;
            auto& rec = p.second;
            if(!filterOrg.empty()&&rec.org!=filterOrg)continue;
            cnt++;
            cout<<setw(20)<<rec.username<<setw(15)<<rec.org<<setw(14)<<roleToStr(rec.role)
                <<setw(10)<<(rec.active?"YES":"NO")<<setw(12)<<rec.accounts.size()
                <<rec.lastLogin<<"\n";
        }
        if(cnt==0) printColor("  No users found.\n","yellow");
        printSeparator('-',70);
        cout<<"  Total: "<<cnt<<"\n";
        printSeparator('-',70);
        flushOut();
    }

    void viewUserFullDetails(const string& actorOrg, const string& actor) {
        cout<<"  Username: "; flushOut(); string uname = readToken();
        if(!allUsers.count(uname)){printColor("  Not found.\n","red");return;}
        auto&u=allUsers[uname];
        printSeparator('-',60);
        printColor("  FULL DETAILS — "+uname+"\n","magenta");
        printSeparator('-',60);
        cout<<"  Org         : "<<u.org<<"\n";
        cout<<"  Role        : "<<roleToStr(u.role)<<"\n";
        cout<<"  Created     : "<<u.createdAt<<"\n";
        cout<<"  Last Login  : "<<u.lastLogin<<"\n";
        cout<<"  Failed Atmp : "<<u.failedAttempts<<"\n";
        cout<<"  Active      : "<<(u.active?"YES":"NO")<<"\n";
        cout<<"  Master Hash : "<<u.masterHash<<"\n";
        cout<<"  Master Salt : "<<u.masterSalt<<"\n";
        cout<<"  PW History  : "<<u.passwordHistory.size()<<" entries\n\n";
        string rtResult = rainbowTable.lookup(u.masterHash);
        if(!rtResult.empty())
            printColor("  [!] MASTER HASH FOUND IN RAINBOW TABLE — FORCE CHANGE!\n","red");
        if(!u.accounts.empty()){
            printColor("  Site Accounts:\n","bold");
            for(int i=0;i<(int)u.accounts.size();i++){
                auto&e=u.accounts[i];
                cout<<"  "<<i+1<<". Site      : "<<e.site<<"\n";
                cout<<"     Hash      : "<<e.hash<<"\n";
                cout<<"     Salt      : "<<e.salt<<"\n";
                cout<<"     Strength  : "<<e.strength<<"\n";
                cout<<"     Added     : "<<e.addedAt<<"\n";
                cout<<"     Expires   : "<<e.expiresAt<<"\n";
                cout<<"     ForceChg  : "<<(e.forceChange?"YES":"NO")<<"\n";
                string rc=rainbowTable.lookup(e.hash);
                if(!rc.empty()) printColor("     [!] SITE HASH IN RAINBOW TABLE!\n","red");
                secAnalyzer.adminStrengthReport(e.prefix8,e.site);
            }
        } else {
            printColor("  No site accounts.\n","yellow");
        }
        auditLog.log(actorOrg,actor,"VIEW_USER_DETAILS",uname,"");
        printSeparator('-',60);
    }

    void toggleUserActive(const string& actorOrg, const string& actor) {
        cout<<"  Username: "; flushOut(); string uname = readToken();
        if(!allUsers.count(uname)){printColor("  Not found.\n","red");return;}
        if(isReserved(uname)){printColor("  Cannot modify superadmin.\n","red");return;}
        allUsers[uname].active=!allUsers[uname].active;
        string st=allUsers[uname].active?"ENABLED":"DISABLED";
        saveAllData();
        auditLog.log(actorOrg,actor,"USER_"+st,uname,"");
        printColor("  User '"+uname+"' is now "+st+".\n","green");
    }

    void forceUserPasswordChange(const string& actorOrg, const string& actor) {
        cout<<"  Username: "; flushOut(); string uname = readToken();
        if(!allUsers.count(uname)){printColor("  Not found.\n","red");return;}
        allUsers[uname].forceChange=true;
        saveAllData();
        auditLog.log(actorOrg,actor,"FORCE_PW_CHANGE",uname,"Admin flagged");
        printColor("  '"+uname+"' will be required to change password on next login.\n","green");
    }

    void deleteUser(const string& actorOrg, const string& actor) {
        cout<<"  Username to delete: "; flushOut(); string uname = readToken();
        if(isReserved(uname)){printColor("  Cannot delete superadmin.\n","red");return;}
        if(!allUsers.count(uname)){printColor("  Not found.\n","red");return;}
        allUsers.erase(uname);
        saveAllData();
        auditLog.log(actorOrg,actor,"USER_DELETED",uname,"");
        printColor("  User deleted.\n","green");
    }

    void runRainbowTableScan(const string& actorOrg, const string& actor, const string& filterOrg="") {
        printSeparator('=',60);
        printColor("  RAINBOW TABLE SCAN — ALL USERS\n","red");
        printSeparator('=',60);
        int cracked=0,safe=0;
        for(auto& p : allUsers){
            auto& uname = p.first;
            auto& u = p.second;
            if(!filterOrg.empty()&&u.org!=filterOrg)continue;
            string hit=rainbowTable.lookup(u.masterHash);
            if(!hit.empty()){
                cracked++;
                cout<<"  [CRACKED] "<<left<<setw(20)<<uname<<" (org:"<<u.org<<")";
                printColor(" WEAK MASTER PASSWORD\n","red");
            } else safe++;
            for(auto&e:u.accounts){
                string sh=rainbowTable.lookup(e.hash);
                if(!sh.empty()){
                    cracked++;
                    cout<<"  [CRACKED] "<<left<<setw(20)<<uname<<" site:"<<e.site;
                    printColor(" WEAK SITE PASSWORD\n","red");
                }
            }
        }
        printSeparator('-',60);
        cout<<"  Cracked : "<<cracked<<"\n";
        cout<<"  Safe    : "<<safe<<"\n";
        printSeparator('=',60);
        flushOut();
        auditLog.log(actorOrg,actor,"RAINBOW_TABLE_SCAN","ALL","Cracked="+to_string(cracked));
    }

    void orgPolicyReport() {
        listOrganizations();
        printColor("\n  Policy Details:\n","bold");
        for(auto& p : allOrgs){
            auto& n = p.first;
            auto& o = p.second;
            cout<<"  ["<<n<<"]\n";
            cout<<"    Min Len  : "<<o.minPasswordLen<<"\n";
            cout<<"    Upper    : "<<(o.requireUpper?"YES":"NO")<<"\n";
            cout<<"    Digit    : "<<(o.requireDigit?"YES":"NO")<<"\n";
            cout<<"    Special  : "<<(o.requireSpecial?"YES":"NO")<<"\n";
            cout<<"    Expiry   : "<<o.passwordExpiryDays<<" days\n\n";
        }
        flushOut();
    }

    void bulkCreateUsers(const string& actorOrg, const string& actor) {
        printSeparator('-',50);
        printColor("  BULK USER IMPORT SIMULATION\n","magenta");
        cout<<"  How many users to create: "; flushOut(); int n = readInt();
        cout<<"  Organization: "; flushOut(); string org = readToken();
        if(!allOrgs.count(org)){printColor("  Org not found.\n","red");return;}
        int created=0,failed=0;
        for(int i=1;i<=n;i++){
            string uname="bulk_user_"+to_string(i)+"_"+to_string(time(nullptr)%10000);
            string pw="BulkPass@"+to_string(i*997)+"!X";
            if(allUsers.count(uname)){failed++;continue;}
            int salt=primeGen.getRandomPrime();
            long long h=hashEngine.doubleHash(pw,salt);
            UserRecord u;
            u.username=uname;u.org=org;u.role=Role::EMPLOYEE;
            u.masterHash=h;u.masterSalt=salt;
            u.createdAt=getCurrentTimestamp();u.lastLogin="Never";
            u.failedAttempts=0;u.lockedUntil=0;u.active=true;
            u.forceChange=false;
            u.passwordHistory.push_back(h);
            allUsers[uname]=u;
            created++;
        }
        saveAllData();
        auditLog.log(actorOrg,actor,"BULK_IMPORT","","Created="+to_string(created)+" Failed="+to_string(failed));
        printColor("  Created: "+to_string(created)+" | Failed: "+to_string(failed)+"\n","green");
    }

    // ----------------------------------------------------------------
    //  ADMIN PANEL
    // ----------------------------------------------------------------
    void superAdminPanel() {
        printSeparator('*',60);
        printColor("       SUPERADMIN PANEL — DarkShield\n","magenta");
        printSeparator('*',60);
        while(true){
            cout<<"\n";
            printColor("  ===== SuperAdmin Menu =====\n","magenta");
            cout<<"   1.  Create Organization\n";
            cout<<"   2.  List Organizations + Policies\n";
            cout<<"   3.  Create User\n";
            cout<<"   4.  List All Users\n";
            cout<<"   5.  View Full User Details (hash+salt+entropy)\n";
            cout<<"   6.  Enable/Disable User\n";
            cout<<"   7.  Force Password Change (user)\n";
            cout<<"   8.  Delete User\n";
            cout<<"   9.  Rainbow Table Scan (ALL users)\n";
            cout<<"  10.  View Audit Log\n";
            cout<<"  11.  Export Audit Log to File\n";
            cout<<"  12.  Bulk User Import\n";
            cout<<"  13.  Show Raw Encrypted File (demo)\n";
            cout<<"  14.  Change Vault Encryption Key\n";
            cout<<"   0.  Logout\n";
            int c = readChoice("magenta");
            switch(c){
                case 1:  createOrganization("SYSTEM","superadmin"); break;
                case 2:  orgPolicyReport(); break;
                case 3:  createUser("SYSTEM","superadmin",Role::SUPERADMIN); break;
                case 4:  listUsers(); break;
                case 5:  viewUserFullDetails("SYSTEM","superadmin"); break;
                case 6:  toggleUserActive("SYSTEM","superadmin"); break;
                case 7:  forceUserPasswordChange("SYSTEM","superadmin"); break;
                case 8:  deleteUser("SYSTEM","superadmin"); break;
                case 9:  runRainbowTableScan("SYSTEM","superadmin"); break;
                case 10: auditLog.printLogs("ALL",100); break;
                case 11: auditLog.exportToFile("ALL"); break;
                case 12: bulkCreateUsers("SYSTEM","superadmin"); break;
                case 13:
                    VaultEncryption::showRawFileSample(DATA_FILE);
                    if(g_vaultKey.empty())
                        printColor("  (No vault key set — file is plaintext above)\n","yellow");
                    else
                        printColor("  (This is what an attacker sees without the vault key)\n","green");
                    break;
                case 14: {
                    printSeparator('-',50);
                    printColor("  CHANGE VAULT KEY\n","magenta");
                    printColor("  WARNING: Old encrypted file will be re-encrypted with new key.\n","yellow");
                    cout<<"  New Vault Key (ENTER to remove encryption): "; flushOut();
                    string newKey = readLine();
                    g_vaultKey = newKey;
                    saveAllData();
                    if(!newKey.empty())
                        printColor("  Vault key updated. File re-encrypted.\n","green");
                    else
                        printColor("  Encryption removed. File is now plaintext.\n","yellow");
                    auditLog.log("SYSTEM","superadmin","VAULT_KEY_CHANGED","","");
                    break;
                }
                case 0:  printColor("  Exiting superadmin panel.\n","magenta"); return;
                default: printColor("  Invalid.\n","red");
            }
        }
    }

    void adminPanel(UserRecord& u) {
        printSeparator('*',60);
        printColor("       ADMIN PANEL ["+u.org+"] — DarkShield\n","magenta");
        printSeparator('*',60);
        while(true){
            cout<<"\n";
            printColor("  ===== Admin Menu ["+u.org+"] =====\n","magenta");
            cout<<"   1. Create User (in my org)\n";
            cout<<"   2. List Users (my org)\n";
            cout<<"   3. View Full User Details\n";
            cout<<"   4. Enable/Disable User\n";
            cout<<"   5. Force Password Change\n";
            cout<<"   6. Rainbow Table Scan (my org)\n";
            cout<<"   7. View Audit Log (my org)\n";
            cout<<"   8. Export Audit Log\n";
            cout<<"   0. Back to User Menu\n";
            int c = readChoice("magenta");
            switch(c){
                case 1: createUser(u.org,u.username,u.role); break;
                case 2: listUsers(u.org); break;
                case 3: viewUserFullDetails(u.org,u.username); break;
                case 4: toggleUserActive(u.org,u.username); break;
                case 5: forceUserPasswordChange(u.org,u.username); break;
                case 6: runRainbowTableScan(u.org,u.username,u.org); break;
                case 7: auditLog.printLogs(u.org,50); break;
                case 8: auditLog.exportToFile(u.org); break;
                case 0: return;
                default: printColor("  Invalid.\n","red");
            }
        }
    }

    void managerPanel(UserRecord& u) {
        while(true){
            cout<<"\n";
            printColor("  ===== Manager Menu ["+u.org+"] =====\n","cyan");
            cout<<"   1. List Users (my org)\n";
            cout<<"   2. View Audit Log (my org)\n";
            cout<<"   0. Back\n";
            int c = readChoice("cyan");
            switch(c){
                case 1: listUsers(u.org); break;
                case 2: auditLog.printLogs(u.org,30); break;
                case 0: return;
                default: printColor("  Invalid.\n","red");
            }
        }
    }

    // ----------------------------------------------------------------
    //  USER FEATURES
    // ----------------------------------------------------------------
    void addSitePassword(UserRecord& u) {
        auto& org=allOrgs.count(u.org)?allOrgs[u.org]:allOrgs["default"];
        cout<<"  Website  : "; flushOut(); string site = readToken();
        for(auto&e:u.accounts){
            if(e.site==site){
                printColor("  Site already stored. Use update option.\n","yellow");
                return;
            }
        }
        string pw;
        while(true){
            pw = getPassword("  Password : ");
            auto viol=secAnalyzer.policyViolations(pw,
                org.minPasswordLen,org.requireUpper,org.requireDigit,org.requireSpecial);
            if(!viol.empty()){
                printColor("  Your org requires:\n","red");
                for(auto&v:viol) cout<<"    - "<<v<<"\n";
                printColor("  Please choose a stronger password.\n","yellow");
                continue;
            }
            if(rainbowTable.isInRainbowTable(pw)){
                printColor("  This password is too common (rainbow table match)!\n","red");
                printColor("  Please choose a different password.\n","yellow");
                continue;
            }
            if(!u.prefixes.empty()&&prefixChecker.tooSimilar(pw,u.prefixes)){
                printColor("  WARNING: Too similar to an existing password.\n","yellow");
                printColor("  Please use a more unique password.\n","yellow");
                continue;
            }
            break;
        }
        vector<int> salts=primeGen.getKDistinct(3);
        long long h=hashEngine.tripleHash(pw,salts);
        string strength=secAnalyzer.checkStrength(pw);
        string prefix=pw.substr(0,min((int)pw.size(),8));
        time_t exp=time(nullptr)+(long long)org.passwordExpiryDays*86400;
        char buf[32]; strftime(buf,sizeof(buf),"%Y-%m-%d",localtime(&exp));
        PasswordEntry e;
        e.site=site;e.hash=h;e.salt=salts[0];e.strength=strength;
        e.prefix8=prefix;e.addedAt=getCurrentTimestamp();e.expiresAt=string(buf);e.forceChange=false;
        u.accounts.push_back(e);
        u.prefixes.push_back(prefix.substr(0,min((int)prefix.size(),4)));
        saveAllData();
        auditLog.log(u.org,u.username,"SITE_PASSWORD_ADDED",site,"Strength="+strength);
        printColor("  Password saved for: "+site+"\n","green");
        secAnalyzer.userStrengthReport(pw);
        cout<<"  Expires on  : "<<string(buf)<<"\n";
        flushOut();
    }

    void viewSitePasswords(UserRecord& u) {
        if(u.accounts.empty()){printColor("  No site accounts.\n","yellow");return;}
        printSeparator('-',65);
        printColor("  MY SITE PASSWORDS ["+u.username+"]\n","bold");
        printSeparator('-',65);
        cout<<left<<setw(4)<<"#"<<setw(25)<<"Site"<<setw(14)<<"Strength"<<"Expires\n";
        printSeparator('-',65);
        int idx=1;
        for(auto&e:u.accounts){
            cout<<setw(4)<<idx++<<setw(25)<<e.site<<setw(14)<<e.strength<<e.expiresAt;
            if(e.forceChange) printColor(" [CHANGE REQUIRED]","red");
            cout<<"\n";
        }
        printSeparator('-',65);
        printColor("  (Hash/salt/entropy visible in admin panel only)\n","yellow");
        flushOut();
    }

    void updateSitePassword(UserRecord& u) {
        if(u.accounts.empty()){printColor("  No sites to update.\n","yellow");return;}
        viewSitePasswords(u);
        cout<<"  Select site # to update: "; flushOut(); int idx = readInt();
        if(idx<1||idx>(int)u.accounts.size()){printColor("  Invalid.\n","red");return;}
        auto& e=u.accounts[idx-1];
        auto& org=allOrgs.count(u.org)?allOrgs[u.org]:allOrgs["default"];
        string pw;
        while(true){
            pw = getPassword("  New Password: ");
            auto viol=secAnalyzer.policyViolations(pw,
                org.minPasswordLen,org.requireDigit,org.requireDigit,org.requireSpecial);
            if(!viol.empty()){
                for(auto&v:viol) cout<<"    - "<<v<<"\n"; continue;
            }
            if(rainbowTable.isInRainbowTable(pw)){
                printColor("  Rainbow table match — too weak.\n","red"); continue;
            }
            break;
        }
        vector<int> salts=primeGen.getKDistinct(3);
        e.hash=hashEngine.tripleHash(pw,salts);
        e.salt=salts[0];
        e.strength=secAnalyzer.checkStrength(pw);
        e.prefix8=pw.substr(0,min((int)pw.size(),8));
        e.addedAt=getCurrentTimestamp();
        time_t exp=time(nullptr)+(long long)org.passwordExpiryDays*86400;
        char buf[32]; strftime(buf,sizeof(buf),"%Y-%m-%d",localtime(&exp));
        e.expiresAt=string(buf); e.forceChange=false;
        saveAllData();
        auditLog.log(u.org,u.username,"SITE_PASSWORD_UPDATED",e.site,"");
        printColor("  Password updated for: "+e.site+"\n","green");
        secAnalyzer.userStrengthReport(pw);
    }

    void deleteSitePassword(UserRecord& u){
        if(u.accounts.empty()){printColor("  No sites.\n","yellow");return;}
        viewSitePasswords(u);
        cout<<"  Select # to delete: "; flushOut(); int idx = readInt();
        if(idx<1||idx>(int)u.accounts.size()){printColor("  Invalid.\n","red");return;}
        string site=u.accounts[idx-1].site;
        u.accounts.erase(u.accounts.begin()+idx-1);
        saveAllData();
        auditLog.log(u.org,u.username,"SITE_PASSWORD_DELETED",site,"");
        printColor("  Deleted: "+site+"\n","green");
    }

    void checkPasswordStrength(UserRecord& u) {
        string pw = getPassword("  Password to check: ");
        secAnalyzer.userStrengthReport(pw);
        auto& org=allOrgs.count(u.org)?allOrgs[u.org]:allOrgs["default"];
        auto viol=secAnalyzer.policyViolations(pw,
            org.minPasswordLen,org.requireUpper,org.requireDigit,org.requireSpecial);
        if(viol.empty()) printColor("  Meets org policy: YES\n","green");
        else{
            printColor("  Meets org policy: NO\n","red");
            for(auto&v:viol) cout<<"    - "<<v<<"\n";
        }
        if(rainbowTable.isInRainbowTable(pw))
            printColor("  Rainbow table: MATCH (very common password!)\n","red");
        else
            printColor("  Rainbow table: Not found (good)\n","green");
        flushOut();
    }

    void runPasswordAudit(UserRecord& u) {
        printSeparator('=',60);
        printColor("  PASSWORD AUDIT — "+u.username+"\n","cyan");
        printSeparator('=',60);
        if(u.accounts.empty()){printColor("  No accounts.\n","yellow");return;}
        int weak=0,mod=0,str=0,reused=0,expired=0;
        set<long long> seen;
        for(auto&e:u.accounts){
            cout<<"  "<<left<<setw(25)<<e.site<<" | "<<setw(12)<<e.strength;
            if(e.strength=="Very Weak"||e.strength=="Weak"){printColor(" [WEAK]","red");weak++;}
            else if(e.strength=="Moderate"){printColor(" [MOD]","yellow");mod++;}
            else{printColor(" [STRONG]","green");str++;}
            if(seen.count(e.hash)){printColor(" [REUSED!]","red");reused++;}
            seen.insert(e.hash);
            if(e.expiresAt<getCurrentTimestamp().substr(0,10)){
                printColor(" [EXPIRED]","red");expired++;
            }
            cout<<"\n";
        }
        printSeparator('-',60);
        cout<<"  Weak/Very Weak : "<<weak<<"\n";
        cout<<"  Moderate       : "<<mod<<"\n";
        cout<<"  Strong+        : "<<str<<"\n";
        if(reused>0)  printColor("  Reused Passwords: "+to_string(reused)+"\n","red");
        else          printColor("  No password reuse. Good.\n","green");
        if(expired>0) printColor("  Expired Passwords: "+to_string(expired)+"\n","red");
        printSeparator('=',60);
        flushOut();
    }

    void detectClusters(UserRecord& u) {
        auto& accs=u.accounts;
        int n=(int)accs.size();
        if(n<2){printColor("  Need 2+ sites.\n","yellow");return;}
        DSU dsu(n);
        for(int i=0;i<n;i++)
            for(int j=i+1;j<n;j++)
                if(accs[i].hash==accs[j].hash||prefixChecker.score(accs[i].prefix8,accs[j].prefix8)>=0.65)
                    dsu.unite(i,j);
        map<int,vector<int>> clusters;
        for(int i=0;i<n;i++) clusters[dsu.find(i)].push_back(i);
        printSeparator('=',60);
        printColor("  DSU CLUSTER DETECTION — "+u.username+"\n","cyan");
        printSeparator('=',60);
        int risky=0,safe=0;
        for(auto& p : clusters){
            auto& root = p.first;
            auto& members = p.second;
            if((int)members.size()>1){
                risky++;
                printColor("  [!] RISKY CLUSTER ("+to_string(members.size())+" linked):\n","red");
                for(int idx:members)
                    cout<<"    -> "<<left<<setw(22)<<accs[idx].site
                        <<" | "<<accs[idx].strength<<"\n";
                printColor("    Use unique passwords per site!\n","yellow");
                cout<<"\n";
            } else safe++;
        }
        cout<<"  Risky Clusters : "<<risky<<"\n";
        cout<<"  Safe (Unique)  : "<<safe<<"\n";
        if(risky==0) printColor("  All unique!\n","green");
        printSeparator('=',60);
        flushOut();
    }

    // ----------------------------------------------------------------
    //  USER MENU
    // ----------------------------------------------------------------
    void userMenu(UserRecord& u) {
        while(true){
            cout<<"\n";
            string roleLabel="["+roleToStr(u.role)+"]";
            printColor("  ======= User Menu "+roleLabel+" ["+u.username+"] =======\n","cyan");
            cout<<"   1.  Add Site Password\n";
            cout<<"   2.  View My Sites\n";
            cout<<"   3.  Update Site Password\n";
            cout<<"   4.  Delete Site Password\n";
            cout<<"   5.  Check Password Strength\n";
            cout<<"   6.  Password Audit Report\n";
            cout<<"   7.  Password Cluster Detection (DSU)\n";
            if(u.role==Role::ADMIN||u.role==Role::SUPERADMIN)
                cout<<"   8.  Admin Panel\n";
            if(u.role==Role::MANAGER)
                cout<<"   8.  Manager Panel\n";
            cout<<"   0.  Logout\n";
            int c = readChoice("bold");
            switch(c){
                case 1: addSitePassword(u); break;
                case 2: viewSitePasswords(u); break;
                case 3: updateSitePassword(u); break;
                case 4: deleteSitePassword(u); break;
                case 5: checkPasswordStrength(u); break;
                case 6: runPasswordAudit(u); break;
                case 7: detectClusters(u); break;
                case 8:
                    if(u.role==Role::ADMIN||u.role==Role::SUPERADMIN) adminPanel(u);
                    else if(u.role==Role::MANAGER) managerPanel(u);
                    else printColor("  No access.\n","red");
                    break;
                case 0:
                    printColor("  Logged out. Goodbye, "+u.username+"!\n","green");
                    auditLog.log(u.org,u.username,"LOGOUT","","");
                    return;
                default: printColor("  Invalid.\n","red");
            }
        }
    }

    // ----------------------------------------------------------------
    //  REGISTER
    //  FIX: cin.ignore ka placement fix kiya — ab consistently
    //       readLine / readToken use hota hai.
    // ----------------------------------------------------------------
    void registerUser() {
        ensureDefaultOrg();
        printSeparator('-',50);
        printColor("  USER REGISTRATION\n","bold");
        cout<<"  Username     : "; flushOut(); string uname = readToken();
        if(isReserved(uname)){printColor("  Reserved.\n","red");return;}
        if(allUsers.count(uname)){printColor("  Username taken.\n","red");return;}
        cout<<"  Organization : "; flushOut(); string org = readToken();
        if(!allOrgs.count(org)){printColor("  Org not found. Using 'default'.\n","yellow");org="default";}
        auto& orgRef=allOrgs[org];
        cout<<"\n  Password policy for '"<<org<<"':\n";
        cout<<"    Min length: "<<orgRef.minPasswordLen<<"\n";
        cout<<"    Uppercase : "<<(orgRef.requireUpper?"required":"optional")<<"\n";
        cout<<"    Digit     : "<<(orgRef.requireDigit?"required":"optional")<<"\n";
        cout<<"    Special   : "<<(orgRef.requireSpecial?"required":"optional")<<"\n\n";
        flushOut();
        string pw;
        while(true){
            pw = getPassword("  Password     : ");
            auto viol=secAnalyzer.policyViolations(pw,
                orgRef.minPasswordLen,orgRef.requireUpper,orgRef.requireDigit,orgRef.requireSpecial);
            if(!viol.empty()){
                printColor("  Policy violations:\n","red");
                for(auto&v:viol) cout<<"    - "<<v<<"\n";
                continue;
            }
            if(rainbowTable.isInRainbowTable(pw)){
                printColor("  This password is in rainbow table — too weak!\n","red");
                printColor("  Tip: Use a mix of uppercase, lowercase, digits and symbols.\n","yellow");
                continue;
            }
            break;
        }
        int salt=primeGen.getRandomPrime();
        long long h=hashEngine.doubleHash(pw,salt);
        UserRecord u;
        u.username=uname;u.org=org;u.role=Role::EMPLOYEE;
        u.masterHash=h;u.masterSalt=salt;
        u.createdAt=getCurrentTimestamp();u.lastLogin="Never";
        u.failedAttempts=0;u.lockedUntil=0;u.active=true;
        u.forceChange=false;
        u.passwordHistory.push_back(h);
        allUsers[uname]=u;
        saveAllData();
        auditLog.log(org,uname,"USER_REGISTERED","","Org="+org);
        cout<<"\n";
        printColor("  Registration Successful!\n","green");
        secAnalyzer.userStrengthReport(pw);
        printSeparator('-',50);
    }

    // ----------------------------------------------------------------
    //  LOGIN
    // ----------------------------------------------------------------
    void loginFlow() {
        cout<<"  Username : "; flushOut(); string uname = readToken();

        if(uname==SUPERADMIN_USER){
            string pw = getPassword("  Password : ");
            if(pw==SUPERADMIN_PASS){
                printColor("  SuperAdmin login successful!\n","magenta");
                auditLog.log("SYSTEM","superadmin","LOGIN","","SuperAdmin session");
                superAdminPanel();
            } else {
                printColor("  Incorrect password.\n","red");
            }
            return;
        }

        if(!allUsers.count(uname)){printColor("  User not found.\n","red");return;}
        auto& u=allUsers[uname];

        if(!u.active){printColor("  Account disabled. Contact admin.\n","red");return;}

        if(u.lockedUntil>time(nullptr)){
            int wait=(int)(u.lockedUntil-time(nullptr));
            printColor("  Account locked. Wait "+to_string(wait)+"s.\n","red");
            return;
        }

        string pw = getPassword("  Password : ");
        long long entered=hashEngine.doubleHash(pw,u.masterSalt);
        if(entered!=u.masterHash){
            u.failedAttempts++;
            if(u.failedAttempts>=MAX_LOGIN_TRIES){
                u.lockedUntil=time(nullptr)+LOCKOUT_SECONDS;
                printColor("  Too many failures. Account locked for "+to_string(LOCKOUT_SECONDS)+"s.\n","red");
                auditLog.log(u.org,uname,"ACCOUNT_LOCKED","","FailedAttempts="+to_string(u.failedAttempts));
            } else {
                int left=MAX_LOGIN_TRIES-u.failedAttempts;
                printColor("  Incorrect password. "+to_string(left)+" attempt(s) left.\n","red");
            }
            saveAllData();
            return;
        }

        u.failedAttempts=0;
        u.lockedUntil=0;
        u.lastLogin=getCurrentTimestamp();
        saveAllData();
        auditLog.log(u.org,uname,"LOGIN","","Role="+roleToStr(u.role));
        printColor("  Login successful! Welcome, "+uname+" ("+roleToStr(u.role)+")\n","green");

        if(u.forceChange){
            forcePasswordChange(u);
        }

        string rtHit=rainbowTable.lookup(u.masterHash);
        if(!rtHit.empty()){
            printColor("  [SECURITY ALERT] Your master password is too weak!\n","red");
            forcePasswordChange(u);
        }

        userMenu(u);
    }

    void printHeader() {
        printSeparator('=',60);
        printColor("     DarkShield: Secure Enterprise Password Vault System\n","cyan");
        printColor("     Designed for Software Company Integration\n","cyan");
        printSeparator('=',60);
    }

public:
    DarkShieldVault() {
        // stdout unbuffered — Python UI ke saath sahi kaam kare
        setvbuf(stdout, nullptr, _IONBF, 0);

        printColor("  Initializing prime sieve (up to 200000)...\n","yellow");
        primeGen.sieve(200000);
        printColor("  Primes ready: ","green"); cout<<primeGen.total()<<"\n"; flushOut();
        printColor("  Building rainbow table...\n","yellow");
        rainbowTable.buildTable();
        printColor("  Rainbow table entries: ","green"); cout<<rainbowTable.tableSize()<<"\n"; flushOut();

        // ---- VAULT KEY SETUP ----------------------------------
        // FIX: seedha getline use karo; koi cin.ignore nahi chahiye
        // kyunki constructor mein yeh pehli cin call hai.
        printSeparator('-',60);
        printColor("  VAULT ENCRYPTION SETUP\n","cyan");
        printColor("  Enter vault key to encrypt/decrypt the data file.\n","yellow");
        printColor("  (Press ENTER to skip — file will be UNENCRYPTED)\n","yellow");
        cout<<"  Vault Key : "; flushOut();
        string vk;
        getline(cin, vk);
        // trailing \r strip (Windows CRLF edge case)
        if(!vk.empty() && vk.back()=='\r') vk.pop_back();
        if(!vk.empty()){
            g_vaultKey = vk;
            printColor("  Vault key set. File I/O will be XOR-encrypted.\n","green");
        } else {
            printColor("  No key entered. Running without file encryption.\n","yellow");
        }
        printSeparator('-',60);
        flushOut();

        ensureDefaultOrg();
        loadAllData();
        int loaded=(int)allUsers.size();
        if(loaded>0)
            printColor("  Loaded "+to_string(loaded)+" user(s) from "+DATA_FILE+"\n","green");
        else
            printColor("  Fresh start — no saved data.\n","yellow");
        cout<<"\n"; flushOut();
    }

    void menu() {
        printHeader();
        printSeparator('-',60);
        printColor("  SuperAdmin  ->  username : superadmin\n","magenta");
        printColor("                  password : SuperAdmin@DarkShield#2024!\n","magenta");
        printSeparator('-',60);
        while(true){
            cout<<"\n";
            printColor("  ======= DarkShield — Main Menu =======\n","cyan");
            cout<<"   1. Register (Employee self-registration)\n";
            cout<<"   2. Login\n";
            cout<<"   0. Exit\n";
            int c = readChoice("bold");
            switch(c){
                case 1: registerUser(); break;
                case 2: loginFlow(); break;
                case 0:
                    printColor("\n  Thank you for using DarkShield. Stay Secure!\n\n","green");
                    return;
                default: printColor("  Invalid choice.\n","red");
            }
        }
    }
};

// ============================================================
//  MAIN
// ============================================================
int main() {
    // Line buffering disable — Python pipe ke saath zaroori hai
    setvbuf(stdout, nullptr, _IONBF, 0);
    setvbuf(stdin,  nullptr, _IONBF, 0);

    DarkShieldVault vault;
    vault.menu();
    return 0;
}