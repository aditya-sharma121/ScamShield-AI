import os,re
from datetime import timezone
from urllib.parse import urlparse
import psycopg
from fastapi import FastAPI,HTTPException
from fastapi.responses import FileResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel,Field
app=FastAPI(title="ScamShield AI API",version="1.0.0")
app.mount("/assets",StaticFiles(directory="dist/assets"),name="assets")
@app.get("/",include_in_schema=False)
def frontend(): return FileResponse("dist/index.html")
RULES=[
("Banking & credentials",38,["otp","one-time password","one time password","upi pin","atm pin","cvv","net banking password","ओटीपी","यूपीआई पिन","पासवर्ड"]),
("KYC & account pressure",24,["kyc expired","complete kyc","update kyc","account will be blocked","account blocked","account suspended","खाता बंद","केवाईसी अपडेट"]),
("UPI/payment manipulation",27,["upi collect","collect request","approve payment","payment request","request money","refund process","पेमेंट रिक्वेस्ट","कलेक्ट रिक्वेस्ट","रिफंड पाने"]),
("QR/payment instruction",22,["scan this qr","scan qr","qr code to receive","qr स्कैन","क्यूआर स्कैन","पैसे पाने के लिए"]),
("Official identity impersonation",13,["bank officer","rbi officer","police officer","customs officer","income tax officer","customer care executive"]),
("Urgency or threat",18,["account will be closed","will be blocked today","last warning","within 24 hours","immediately","urgent action","final notice","आज ही","तुरंत","खाता बंद हो जाएगा","सिम बंद","जुर्माना लगेगा"]),
("Prize/free-benefit lure",25,["free recharge","free mobile recharge","फ्री रिचार्ज","मुफ्त रिचार्ज","फ्री मोबाइल रिचार्ज","cash prize","you have won","winner","lottery","lucky draw","claim your reward","इनाम","लॉटरी","मुफ्त उपहार","कैशबैक"]),
("Government-benefit claim",20,["प्रधान मंत्री","प्रधानमंत्री","सरकारी योजना","सरकार की योजना","government scheme","pm yojana","subsidy","सरकारी सहायता","आवास योजना","पेंशन योजना"]),
("Identity-document update",22,["aadhaar update","pan card update","aadhaar blocked","pan card blocked","आधार अपडेट","पैन कार्ड अपडेट","aadhaar verification"]),
("Job/upfront-fee offer",24,["work from home","part time job","daily income","earn money daily","registration fee for job","job offer fee","training fee","interview fee","घर बैठे कमाएं","रोजाना कमाई","पार्ट टाइम जॉब","नौकरी के लिए फीस","रजिस्ट्रेशन फीस"]),
("Loan/advance-fee claim",25,["loan approved","instant loan","processing fee","loan release fee","advance fee","loan without documents","लोन अप्रूव","तुरंत लोन","लोन रिलीज फीस","प्रोसेसिंग फीस"]),
("Investment/guaranteed-return claim",27,["guaranteed returns","double your money","risk free investment","daily profit","100% profit","sure shot profit","crypto investment","trading tips","पैसा डबल","गारंटीड रिटर्न","रोज मुनाफा","निश्चित लाभ"]),
("Parcel/delivery-fee claim",23,["pay customs fee","parcel held","delivery failed","package detained","redelivery fee","courier charge","customs clearance","पार्सल रोक","डिलीवरी फेल","कस्टम फीस"]),
("Remote-access/app-install instruction",32,["install anydesk","install teamviewer","remote access","screen sharing","share your screen","download apk","install apk","allow accessibility","एनीडेस्क","टीमव्यूअर","स्क्रीन शेयर","एपीके इंस्टॉल"]),
("Unsolicited tech-support contact",15,["virus detected call","computer infected call","toll free support","tech support number","customer care number","helpline number","support number"]),
("Urgent/secretive money request",25,["send money urgently","emergency transfer","keep this confidential","do not tell anyone","gift card payment","buy gift cards","share this code","मुझे तुरंत पैसे भेजो","किसी को मत बताना"]),
("Message-forwarding pressure",10,["forward this","share with","send to 10","10 लोगों","दस लोगों","सबको भेजें","आगे भेजें"])]
URL_RE=re.compile(r"""https?://[^\s<>"']+""",re.I)
SHORT={"bit.ly","tinyurl.com","t.co","cutt.ly","rb.gy","shorturl.at"}
WORDS=("offer","claim","reward","gift","recharge","bonus","prize","verify","kyc","refund","login","secure","support")
class ScanRequest(BaseModel):
 text:str=Field(min_length=1,max_length=50000)
def db():
 dsn=os.getenv("DATABASE_URL")
 if not dsn: raise RuntimeError("DATABASE_URL missing")
 return psycopg.connect(dsn,connect_timeout=5)
def analyse(text):
 t=text.lower();score=0;signals=[];cats=[]
 for cat,pts,words in RULES:
  if any(w in t for w in words): score+=pts;cats.append(cat);signals.append(cat+": matching warning patterns found")
 urls=list(dict.fromkeys(URL_RE.findall(text)));hosts=[]
 for raw in urls:
  try:
   u=urlparse(raw.rstrip("),.!?।"));h=(u.hostname or "").lower()
   if not h: raise ValueError()
   hosts.append(h)
   if u.scheme!="https": score+=14;signals.append("Link does not use HTTPS")
   if re.fullmatch(r"\d{1,3}(?:\.\d{1,3}){3}",h): score+=35;signals.append("Link uses a raw IP address")
   if h.startswith("xn--") or ".xn--" in h: score+=28;signals.append("Link uses an encoded/punycode domain")
   if len(h.split("."))>=5: score+=12;signals.append("Link has an unusually deep subdomain")
   if any(w in h for w in WORDS): score+=20;signals.append("Link domain contains offer/verification wording often used in lures")
   if h in SHORT: score+=12;signals.append("Shortened link hides its final destination")
  except Exception: score+=18;signals.append("A link could not be parsed normally")
 gov=any(x in t for x in ["प्रधान मंत्री","प्रधानमंत्री","सरकारी योजना","सरकार की योजना","government scheme","pm yojana","subsidy","सरकारी सहायता"])
 if gov and hosts and not any(h in ("gov.in","nic.in") or h.endswith(".gov.in") or h.endswith(".nic.in") for h in hosts): score+=35;signals.append("Government-related claim links to a non-government domain")
 if urls and any(x in t for x in ["login","sign in","verify account","update details","enter password","लॉगिन","वेरिफाई"]): score+=18;signals.append("Link is paired with a login or identity-verification request")
 score=min(100,score);signals=list(dict.fromkeys(signals))
 level="high" if score>=55 else "medium" if score>=25 else "low"
 advice=("Do not click, pay, install apps or share OTP/PIN/passwords. Verify using an official channel you find independently." if level=="high" else "Pause and verify independently. Never share credentials or pay an unexpected fee based only on this message." if level=="medium" else "No listed warning pattern matched strongly. A low score is not proof of safety; verify important requests independently.")
 return {"risk_score":score,"risk_level":level,"signals":signals,"categories":cats,"url_count":len(urls),"recommendation":advice}
@app.get("/api/health")
def health():
 try:
  with db() as c:c.execute("SELECT 1")
  return {"status":"ok","database":"connected"}
 except Exception: raise HTTPException(503,"Database connection unavailable")
@app.post("/api/scan")
def scan(req:ScanRequest):
 result=analyse(req.text)
 try:
  with db() as c: row=c.execute("INSERT INTO scan_events(risk_score,risk_level,categories,signal_count,url_count) VALUES(%s,%s,%s,%s,%s) RETURNING id,created_at",(result["risk_score"],result["risk_level"],result["categories"],len(result["signals"]),result["url_count"])).fetchone()
  result["scan_id"]=row[0];result["created_at"]=row[1].astimezone(timezone.utc).isoformat()
  return result
 except Exception: raise HTTPException(503,"Scan service is temporarily unavailable. Please retry.")
@app.get("/api/stats")
def stats():
 try:
  with db() as c: row=c.execute("SELECT COUNT(*),COUNT(*) FILTER(WHERE risk_level='high'),COUNT(*) FILTER(WHERE risk_level='medium') FROM scan_events").fetchone()
  return {"database":"connected","total_scans":row[0],"high_risk_scans":row[1],"medium_risk_scans":row[2]}
 except Exception: raise HTTPException(503,"Statistics are temporarily unavailable")
