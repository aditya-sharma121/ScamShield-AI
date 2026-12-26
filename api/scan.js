import { neon } from "@neondatabase/serverless";

const rules = [
 ["Banking & credentials",38,["otp","one-time password","one time password","upi pin","atm pin","cvv","net banking password","ओटीपी","यूपीआई पिन","पासवर्ड"]],
 ["KYC & account pressure",24,["kyc expired","complete kyc","update kyc","account will be blocked","account blocked","account suspended","खाता बंद","केवाईसी अपडेट"]],
 ["UPI/payment manipulation",27,["upi collect","collect request","approve payment","payment request","request money","refund process","पेमेंट रिक्वेस्ट","कलेक्ट रिक्वेस्ट","रिफंड पाने"]],
 ["QR/payment instruction",22,["scan this qr","scan qr","qr code to receive","qr स्कैन","क्यूआर स्कैन","पैसे पाने के लिए"]],
 ["Official identity impersonation",13,["bank officer","rbi officer","police officer","customs officer","income tax officer","customer care executive"]],
 ["Urgency or threat",18,["account will be closed","will be blocked today","last warning","within 24 hours","immediately","urgent action","final notice","आज ही","तुरंत","खाता बंद हो जाएगा","सिम बंद","जुर्माना लगेगा"]],
 ["Prize/free-benefit lure",25,["free recharge","free mobile recharge","फ्री रिचार्ज","मुफ्त रिचार्ज","फ्री मोबाइल रिचार्ज","cash prize","you have won","winner","lottery","lucky draw","claim your reward","इनाम","लॉटरी","मुफ्त उपहार","कैशबैक"]],
 ["Government-benefit claim",20,["प्रधान मंत्री","प्रधानमंत्री","सरकारी योजना","सरकार की योजना","government scheme","pm yojana","subsidy","सरकारी सहायता","आवास योजना","पेंशन योजना"]],
 ["Identity-document update",22,["aadhaar update","pan card update","aadhaar blocked","pan card blocked","आधार अपडेट","पैन कार्ड अपडेट","aadhaar verification"]],
 ["Job/upfront-fee offer",24,["work from home","part time job","daily income","earn money daily","registration fee for job","job offer fee","training fee","interview fee","घर बैठे कमाएं","रोजाना कमाई","पार्ट टाइम जॉब","नौकरी के लिए फीस","रजिस्ट्रेशन फीस"]],
 ["Loan/advance-fee claim",25,["loan approved","instant loan","processing fee","loan release fee","advance fee","loan without documents","लोन अप्रूव","तुरंत लोन","लोन रिलीज फीस","प्रोसेसिंग फीस"]],
 ["Investment/guaranteed-return claim",27,["guaranteed returns","double your money","risk free investment","daily profit","100% profit","sure shot profit","crypto investment","trading tips","पैसा डबल","गारंटीड रिटर्न","रोज मुनाफा","निश्चित लाभ"]],
 ["Parcel/delivery-fee claim",23,["pay customs fee","parcel held","delivery failed","package detained","redelivery fee","courier charge","customs clearance","पार्सल रोक","डिलीवरी फेल","कस्टम फीस"]],
 ["Remote-access/app-install instruction",32,["install anydesk","install teamviewer","remote access","screen sharing","share your screen","download apk","install apk","allow accessibility","एनीडेस्क","टीमव्यूअर","स्क्रीन शेयर","एपीके इंस्टॉल"]],
 ["Unsolicited tech-support contact",15,["virus detected call","computer infected call","toll free support","tech support number","customer care number","helpline number","support number"]],
 ["Urgent/secretive money request",25,["send money urgently","emergency transfer","keep this confidential","do not tell anyone","gift card payment","buy gift cards","share this code","मुझे तुरंत पैसे भेजो","किसी को मत बताना"]],
 ["Message-forwarding pressure",10,["forward this","share with","send to 10","10 लोगों","दस लोगों","सबको भेजें","आगे भेजें"]]
];
const shorteners=new Set(["bit.ly","tinyurl.com","t.co","cutt.ly","rb.gy","shorturl.at"]);
const hostWords=["offer","claim","reward","gift","recharge","bonus","prize","verify","kyc","refund","login","secure","support"];
function analyse(text){
 const t=text.toLowerCase(),signals=[],categories=[];let score=0;
 const add=(n,s)=>{score+=n;if(!signals.includes(s))signals.push(s)};
 for(const [cat,pts,words] of rules){if(words.some(w=>t.includes(w))){categories.push(cat);add(pts,cat+": matching warning patterns found")}}
 const urls=[...new Set(text.match(/https?:\/\/[^\s<>"']+/gi)||[])],hosts=[];
 for(const raw of urls){try{const u=new URL(raw.replace(/[),.!?।]+$/,""));const h=u.hostname.toLowerCase();hosts.push(h);
 if(u.protocol!=="https:")add(14,"Link does not use HTTPS");
 if(/^\d{1,3}(\.\d{1,3}){3}$/.test(h))add(35,"Link uses a raw IP address");
 if(h.startsWith("xn--")||h.includes(".xn--"))add(28,"Link uses an encoded/punycode domain");
 if(h.split(".").length>=5)add(12,"Link has an unusually deep subdomain");
 if(hostWords.some(w=>h.includes(w)))add(20,"Link domain contains offer/verification wording often used in lures");
 if(shorteners.has(h))add(12,"Shortened link hides its final destination");
 }catch{add(18,"A link could not be parsed normally")}}
 const gov=["प्रधान मंत्री","प्रधानमंत्री","सरकारी योजना","सरकार की योजना","government scheme","pm yojana","subsidy","सरकारी सहायता"].some(x=>t.includes(x));
 if(gov&&hosts.length&&!hosts.some(h=>h==="gov.in"||h.endsWith(".gov.in")||h==="nic.in"||h.endsWith(".nic.in")))add(35,"Government-related claim links to a non-government domain");
 if(urls.length&&["login","sign in","verify account","update details","enter password","लॉगिन","वेरिफाई"].some(x=>t.includes(x)))add(18,"Link is paired with a login or identity-verification request");
 score=Math.min(100,score);const level=score>=55?"high":score>=25?"medium":"low";
 const recommendation=level==="high"?"Do not click, pay, install apps or share OTP/PIN/passwords. Verify using an official channel you find independently.":level==="medium"?"Pause and verify independently. Never share credentials or pay an unexpected fee based only on this message.":"No listed warning pattern matched strongly. A low score is not proof of safety; verify important requests independently.";
 return {risk_score:score,risk_level:level,signals,categories,url_count:urls.length,recommendation};
}
export default async function handler(req,res){
 if(req.method!=="POST")return res.status(405).json({detail:"Method not allowed"});
 if(!process.env.DATABASE_URL)return res.status(503).json({detail:"Database is not configured"});
 const text=req.body?.text;
 if(typeof text!=="string"||!text.trim())return res.status(400).json({detail:"Message text is required"});
 if(text.length>50000)return res.status(413).json({detail:"Message is too long (50,000 character limit)."});
 const result=analyse(text);
 try{
  const sql=neon(process.env.DATABASE_URL);
  const rows=await sql`INSERT INTO scan_events(risk_score,risk_level,signal_count,url_count) VALUES(${result.risk_score},${result.risk_level},${result.signals.length},${result.url_count}) RETURNING id,created_at`;
  result.scan_id=rows[0].id;result.created_at=rows[0].created_at;
  return res.status(200).json(result);
 }catch(error){console.error("scan_database_error",error?.message);return res.status(503).json({detail:"Scan service is temporarily unavailable. Please retry."})}
}