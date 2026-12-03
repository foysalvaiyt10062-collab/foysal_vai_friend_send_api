from flask import Flask, request, jsonify
import asyncio
import time
import requests
import urllib3
import aiohttp
from Crypto.Cipher import AES

# config.py থেকে আইডি-পাসওয়ার্ড নেওয়া হচ্ছে
from config import ACCOUNTS_LIST

urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)

app = Flask(__name__)

# ---------- Protobuf & Encryption Helpers ----------
def vr(n):
    d=[]
    while True:
        b=n&0x7F;n>>=7
        if n:b|=0x80
        d.append(b)
        if not n:break
    return bytes(d)

def pb(F):
    p=bytearray()
    for f,v in F.items():
        if isinstance(v,bool):p.extend(vr((f<<3)|0));p.extend(vr(1 if v else 0))
        elif isinstance(v,int):p.extend(vr((f<<3)|0));p.extend(vr(v))
        elif isinstance(v,str):d=v.encode();p.extend(vr((f<<3)|2));p.extend(vr(len(d)));p.extend(d)
        elif isinstance(v,(bytes,bytearray)):d=bytes(v);p.extend(vr((f<<3)|2));p.extend(vr(len(d)));p.extend(d)
    return bytes(p)

def rv(data,pos):
    r=0;s=0
    while pos<len(data):
        b=data[pos];pos+=1;r|=(b&0x7F)<<s
        if not(b&0x80):break
        s+=7
    return r,pos

def parse(data):
    f={};pos=0;n=len(data)
    while pos<n:
        try:k,pos=rv(data,pos)
        except:break
        fn=k>>3;wt=k&7
        try:
            if wt==0:v,pos=rv(data,pos)
            elif wt==2:ln,pos=rv(data,pos);v=data[pos:pos+ln];pos+=ln
            elif wt==5:v=data[pos:pos+4];pos+=4
            elif wt==1:v=data[pos:pos+8];pos+=8
            else:break
        except:break
        f.setdefault(fn,[]).append(v)
    return f

def enc(k,i,p):
    pl=16-(len(p)%16)
    return AES.new(k,AES.MODE_CBC,i).encrypt(p+bytes([pl]*pl))

def dec(k,i,c):
    d=AES.new(k,AES.MODE_CBC,i).decrypt(c)
    pl=d[-1]
    if 1<=pl<=16:d=d[:-pl]
    return d

def strip_prefix(b):
    if len(b)<=64:return b
    try:
        if 8 in parse(b):return b
    except:pass
    try:
        if 8 in parse(b[64:]):return b[64:]
    except:pass
    return b[64:]

def enc_id(x):
    x=int(x)
    d_=['80','81','82','83','84','85','86','87','88','89','8a','8b','8c','8d','8e','8f','90','91','92','93','94','95','96','97','98','99','9a','9b','9c','9d','9e','9f','a0','a1','a2','a3','a4','a5','a6','a7','a8','a9','aa','ab','ac','ad','ae','af','b0','b1','b2','b3','b4','b5','b6','b7','b8','b9','ba','bb','bc','bd','be','bf','c0','c1','c2','c3','c4','c5','c6','c7','c8','c9','ca','cb','cc','cd','ce','cf','d0','d1','d2','d3','d4','d5','d6','d7','d8','d9','da','db','dc','dd','de','df','e0','e1','e2','e3','e4','e5','e6','e7','e8','e9','ea','eb','ec','ed','ee','ef','f0','f1','f2','f3','f4','f5','f6','f7','f8','f9','fa','fb','fc','fd','fe','ff']
    n_=['1','01','02','03','04','05','06','07','08','09','0a','0b','0c','0d','0e','0f','10','11','12','13','14','15','16','17','18','19','1a','1b','1c','1d','1e','1f','20','21','22','23','24','25','26','27','28','29','2a','2b','2c','2d','2e','2f','30','31','32','33','34','35','36','37','38','39','3a','3b','3c','3d','3e','3f','40','41','42','43','44','45','46','47','48','49','4a','4b','4c','4d','4e','4f','50','51','52','53','54','55','56','57','58','59','5a','5b','5c','5d','5e','5f','60','61','62','63','64','65','66','67','68','69','6a','6b','6c','6d','6e','6f','70','71','72','73','74','75','76','77','78','79','7a','7b','7c','7d','7e','7f']
    x=x/128
    if x>128:
        x=x/128
        if x>128:
            x=x/128
            if x>128:
                x=x/128
                strx=int(x);y=(x-int(strx))*128;stry=str(int(y));z=(y-int(stry))*128;strz=str(int(z));n=(z-int(strz))*128;strn=str(int(n));m=(n-int(strn))*128
                return d_[int(m)]+d_[int(n)]+d_[int(z)]+d_[int(y)]+n_[int(x)]
            else:
                strx=int(x);y=(x-int(strx))*128;stry=str(int(y));z=(y-int(stry))*128;strz=str(int(z));n=(z-int(strz))*128;strn=str(int(n))
                return d_[int(n)]+d_[int(z)]+d_[int(y)]+n_[int(x)]
        else:
            strx=int(x);y=(x-int(strx))*128;stry=str(int(y));z=(y-int(stry))*128;strz=str(int(z))
            return d_[int(z)]+d_[int(y)]+n_[int(x)]
    else:
        strx=int(x);y=(x-int(strx))*128;stry=str(int(y))
        return d_[int(y)]+n_[int(x)]

# ---------- Authentication Functions ----------
def oauth(uid, pwd):
    H = {"User-Agent": "GarenaMSDK/4.0.19P4(G011A ;Android 9;en;US;)", "Content-Type": "application/x-www-form-urlencoded"}
    try:
        R = requests.post("https://100067.connect.garena.com/oauth/guest/token/grant", headers=H, data={"uid": uid, "password": pwd, "response_type": "token", "client_type": "2", "client_id": "100067"}, verify=False, timeout=10)
    except Exception:
        return None
    if R.status_code != 200: return None
    try:
        J = R.json()
    except:
        return None
    if "access_token" not in J or "open_id" not in J: return None
    return {"access_token": J["access_token"], "open_id": J["open_id"]}

def major_login(at, oi):
    P = {}
    P[3]=time.strftime("%Y-%m-%d %H:%M:%S");P[4]="free fire";P[5]=1;P[7]="1.132.9"
    P[8]="Android OS 14 / API-34 (UP1A.231005.007/V816.0.15.0.UNQMIXM)"
    P[9]="Handheld";P[10]="Grameenphone";P[11]="CarrierDataNetwork"
    P[12]=1666;P[13]=750;P[14]="352";P[15]="ARM64 FP ASIMD AES | 2400 | 8"
    P[16]=5563;P[17]="Mali-G57 MC2"
    P[18]="OpenGL ES 3.2 v1.r32p1-01eac0.0a0b917d9265b4c01be9925306306139"
    P[19]="Google|9cc73f7a-91f6-40f6-87ec-5b67e597eb8c";P[20]="59.152.5.188"
    P[21]="en";P[22]=oi;P[23]="8";P[24]="Handheld"
    P[25]="Xiaomi 2312DRAABI";P[26]="BD";P[29]=at;P[30]=1
    P[41]="Grameenphone";P[42]="Cellular"
    P[57]="7428b253defc164018c604a1ebbfebdf"
    P[60]=109685;P[61]=58294;P[62]=797;P[63]=18000;P[64]=58818;P[65]=109685
    P[66]=58818;P[67]=109685;P[73]=2
    P[74]="/data/app/~~cqQgpdMykLQEM3odipXatw==/com.dts.freefireth-G6e5yOt1dtuXG5Ambhj18g==/lib/arm64"
    P[76]=1
    P[77]="b8e0cd5e295eee42f5860d3c86e483dd|/data/app/~~cqQgpdMykLQEM3odipXatw==/com.dts.freefireth-G6e5yOt1dtuXG5Ambhj18g==/base.apk"
    P[78]=3;P[79]=2;P[81]="64";P[83]="2019121229";P[85]=3;P[86]="OpenGLES2"
    P[87]=4095;P[88]=8
    P[89]=b"FwQVTgUPX1UaUllDDwcWCRBpWAUOUgsvA1snWlBaO1kFYg=="
    P[90]="Dhaka";P[91]="C";P[92]=8043;P[93]="android"
    P[94]="KqsHT4XbSZhqerDNUhjbS3DxG/4+I62zQU2tZFJN91kBUICAlZ5yujshLKvjlk/KiShfKfis8EeB1PMhFHIodWPncZC4fCHYF3TcTwNj95aWY/S3"
    P[95]=111207;P[96]='{"cur_rate":[60,90,120],"support_etc2":false}'
    P[97]=1;P[98]=1;P[99]="4";P[100]="4";P[102]="GQ]        e";P[103]=1
    P[104]=45174;P[105]=1
    P[106]="https://dl-bs.ggpolarbear.com/live/ABHotUpdates/|https://core-bs.ggpolarbear.com/live/ABHotUpdates/|a4332cb1c1a84e51dd77441e4856ed5a"
    P[107]="1.9393e7b8e53e8aeb"
    
    H = {"User-Agent":"UnityPlayer/2018.4.12f1 (UnityWebRequest/1.0, libcurl/8.5.0-DEV)","Accept":"*/*","Accept-Encoding":"deflate, gzip","X-GA-SV":str(int(time.time())),"Authorization":"Bearer ","X-GA":"v1 1","ReleaseVersion":"OB55","Content-Type":"application/x-www-form-urlencoded","X-Unity-Version":"2018.4.12f1"}
    key = bytes([89,103,38,116,99,37,68,69,117,104,54,37,90,99,94,56])
    iv = bytes([54,111,121,90,68,114,50,50,69,51,121,99,104,106,77,37])
    try:
        R=requests.post("https://loginbp.ppmainecoonghj.com/MajorLogin",headers=H,data=enc(key,iv,pb(P)),verify=False,timeout=10)
    except Exception:
        return None
    if R.status_code not in(200,201) or not R.content:return None
    body=R.content
    f=parse(body)
    j=f.get(8,[None])[0]
    if isinstance(j,bytes):
        try:return j.decode()
        except:pass
    f=parse(body[64:]) if len(body)>64 else {}
    j=f.get(8,[None])[0]
    if isinstance(j,bytes):
        try:return j.decode()
        except:pass
    try:
        d=dec(key,iv,body)
        f=parse(d)
        j=f.get(8,[None])[0]
        if isinstance(j,bytes):return j.decode()
    except:pass
    return None

def get_jwt(uid, pwd):
    acc = oauth(uid, pwd)
    if not acc: return None
    return major_login(acc["access_token"], acc["open_id"])

# ---------- Friend API ----------
def send_friend(target, token):
    H={"Expect":"100-continue","Authorization":f"Bearer {token}","X-Unity-Version":"2018.4.11f1","X-GA":"v1 1","ReleaseVersion":"OB55","Content-Type":"application/x-www-form-urlencoded","User-Agent":"Dalvik/2.1.0 (Linux; U; Android 11; SM-A305F Build/RP1A.200720.012)","Host":"clientbp.ppmainecoonghj.com","Connection":"Keep-Alive","Accept-Encoding":"gzip"}
    D=bytes.fromhex("08c8b5cfea1810"+enc_id(target)+"18012008")
    key = bytes([89,103,38,116,99,37,68,69,117,104,54,37,90,99,94,56])
    iv = bytes([54,111,121,90,68,114,50,50,69,51,121,99,104,106,77,37])
    try:
        R=requests.post("https://clientbp.ppmainecoonghj.com/RequestAddingFriend",headers=H,data=enc(key,iv,D),verify=False,timeout=10)
        return R.status_code == 200
    except Exception:
        return False

def remove_friend(target, token):
    H={"Expect":"100-continue","Authorization":f"Bearer {token}","X-Unity-Version":"2018.4.11f1","X-GA":"v1 1","ReleaseVersion":"OB55","Content-Type":"application/x-www-form-urlencoded","User-Agent":"Dalvik/2.1.0 (Linux; U; Android 11; SM-A305F Build/RP1A.200720.012)","Host":"clientbp.ppmainecoonghj.com","Connection":"Keep-Alive","Accept-Encoding":"gzip"}
    D=bytes.fromhex("08"+enc_id(target)+"1001")
    key = bytes([89,103,38,116,99,37,68,69,117,104,54,37,90,99,94,56])
    iv = bytes([54,111,121,90,68,114,50,50,69,51,121,99,104,106,77,37])
    try:
        R=requests.post("https://clientbp.ppmainecoonghj.com/RemoveFriend",headers=H,data=enc(key,iv,D),verify=False,timeout=10)
        return R.status_code == 200
    except Exception:
        return False

# ---------- Async Helpers ----------
async def get_single_token(uid, pwd):
    loop = asyncio.get_running_loop()
    return await loop.run_in_executor(None, get_jwt, uid, pwd)

async def load_tokens_async():
    tasks = []
    valid_accounts = []
    
    for item in ACCOUNTS_LIST:
        item = item.strip()
        if not item or ":" not in item: continue
        uid, pwd = item.split(":", 1)
        uid, pwd = uid.strip(), pwd.strip()
        if not uid or not pwd: continue
        valid_accounts.append((uid, pwd))
        tasks.append(get_single_token(uid, pwd))
    
    if not tasks: return []

    results = await asyncio.gather(*tasks)
    tokens = []
    for i, res in enumerate(results):
        if res:
            tokens.append((valid_accounts[i][0], res))
    return tokens

async def process_action(token, action, target):
    loop = asyncio.get_running_loop()
    if action == "send":
        return await loop.run_in_executor(None, send_friend, target, token)
    elif action == "remove":
        return await loop.run_in_executor(None, remove_friend, target, token)
    return False

# ---------- Flask Routes ----------
@app.route("/", methods=["GET"])
def home():
    return jsonify({
        "api": "FOYSAL FRIEND BOT API",
        "status": "running",
        "endpoints": {
            "GET /friend?uid=<TARGET_UID>&action=send": "Send friend requests from all accounts",
            "GET /friend?uid=<TARGET_UID>&action=remove": "Remove friend from all accounts"
        }
    })

@app.route("/friend", methods=["GET"])
def handle_friend():
    target = request.args.get("uid")
    action = request.args.get("action", "send").lower() # 'send' or 'remove'

    if not target or not str(target).isdigit():
        return jsonify({"error": "সঠিক UID প্রদান করুন (uid)"}), 400

    if action not in ["send", "remove"]:
        return jsonify({"error": "action হতে হবে 'send' অথবা 'remove'"}), 400

    try:
        loop = asyncio.new_event_loop()
        asyncio.set_event_loop(loop)

        # ১. প্যারালালি সব অ্যাকাউন্টের টোকেন নেওয়া
        tokens = asyncio.run(load_tokens_async())
        
        if not tokens:
            return jsonify({"error": "কোনো অ্যাকাউন্ট লগইন করতে পারেনি। config.py চেক করুন।"}), 500

        # ২. প্যারালালি ফ্রেন্ড রিকোয়েস্ট পাঠানো বা রিমুভ করা
        async def run_actions():
            tasks = [process_action(tok, action, str(target)) for _, tok in tokens]
            return await asyncio.gather(*tasks)

        results = asyncio.run(run_actions())
        success_count = sum(1 for r in results if r)

        return jsonify({
            "status": "success",
            "action": action,
            "target": target,
            "active_tokens": len(tokens),
            "success": success_count,
            "failed": len(tokens) - success_count
        })

    except Exception as e:
        return jsonify({"error": str(e)}), 500


if __name__ == "__main__":
    app.run(host="0.0.0.0", port=3000, debug=True)