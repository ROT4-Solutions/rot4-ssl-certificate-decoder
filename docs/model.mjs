const MAX=1024*1024;
const decoder=new TextDecoder('utf-8',{fatal:true});
function fail(){throw Error('Invalid or unsupported DER certificate structure.');}
function parse(bytes,start=0,end=bytes.length,depth=0){
 if(depth>20||start>=end)fail();
 let p=start,tag=bytes[p++];if((tag&31)===31||p>=end)fail();
 let size=bytes[p++];if(size&128){const n=size&127;if(!n||n>4||p+n>end||bytes[p]===0)fail();size=0;for(let i=0;i<n;i++)size=size*256+bytes[p++];if(size<128)fail();}
 if(size>end-p)fail();return {tag,start,offset:p,end:p+size,bytes:bytes.subarray(p,p+size),depth};
}
function children(bytes,n){if(!(n.tag&32))fail();const out=[];for(let p=n.offset;p<n.end;){const x=parse(bytes,p,n.end,n.depth+1);out.push(x);if(out.length>4096)fail();p=x.end;}return out;}
function expect(n,tag){if(!n||n.tag!==tag)fail();return n;}
function hex(b){return Array.from(b,x=>x.toString(16).padStart(2,'0')).join('').toUpperCase();}
function oid(n){expect(n,6);if(!n.bytes.length||n.bytes.length>128)fail();let parts=[],v=0n,open=false;for(const c of n.bytes){if(!open&&c===128)fail();v=v*128n+BigInt(c&127);open=!!(c&128);if(!open){parts.push(v);v=0n;}}if(open||!parts.length)fail();const a=parts.shift(),first=a<40n?0n:a<80n?1n:2n;return [first,a-first*40n,...parts].join('.');}
const names={'2.5.4.3':'CN','2.5.4.6':'C','2.5.4.7':'L','2.5.4.8':'ST','2.5.4.10':'O','2.5.4.11':'OU','1.2.840.113549.1.9.1':'emailAddress'};
const algorithms={'1.2.840.113549.1.1.11':'SHA256 with RSA','1.2.840.113549.1.1.12':'SHA384 with RSA','1.2.840.113549.1.1.13':'SHA512 with RSA','1.2.840.113549.1.1.1':'RSA','1.2.840.113549.1.1.10':'RSA-PSS','1.2.840.10045.2.1':'EC public key','1.2.840.10045.4.3.2':'ECDSA with SHA256','1.2.840.10045.4.3.3':'ECDSA with SHA384','1.3.101.112':'Ed25519'};
function text(n){if([12,19,22,20,26].includes(n.tag)){try{return decoder.decode(n.bytes);}catch{return 'Hex: '+hex(n.bytes);}}if(n.tag===30&&n.bytes.length%2===0){let s='';for(let i=0;i<n.bytes.length;i+=2)s+=String.fromCharCode(n.bytes[i]*256+n.bytes[i+1]);return s;}return 'Hex: '+hex(n.bytes);}
function dn(bytes,n){return children(bytes,expect(n,48)).map(set=>children(bytes,expect(set,49)).map(seq=>{const [key,val]=children(bytes,expect(seq,48));if(!val)fail();const o=oid(key);return (names[o]||o)+'='+text(val);}).join(' + ')).join(', ');}
function algorithm(bytes,n){const o=oid(children(bytes,expect(n,48))[0]);return (algorithms[o]||'OID '+o)+' ('+o+')';}
function time(n){if(!n||![23,24].includes(n.tag))fail();const v=decoder.decode(n.bytes),m=(n.tag===23?/^(\d{2})(\d{2})(\d{2})(\d{2})(\d{2})(\d{2})Z$/:/^(\d{4})(\d{2})(\d{2})(\d{2})(\d{2})(\d{2})Z$/).exec(v);if(!m)fail();let [y,mo,d,h,mi,s]=m.slice(1).map(Number);if(n.tag===23)y+=y>=50?1900:2000;const iso=String(y).padStart(4,'0')+'-'+[mo,d].map(x=>String(x).padStart(2,'0')).join('-')+'T'+[h,mi,s].map(x=>String(x).padStart(2,'0')).join(':')+'Z';const dt=new Date(iso);if(!Number.isFinite(dt.getTime())||dt.toISOString().slice(0,19)!==iso.slice(0,19))fail();return dt.toISOString();}
export function pemToBytes(value){if(typeof value!=='string'||value.length>MAX*2)throw Error('Certificate is too large.');const m=/^\s*-----BEGIN CERTIFICATE-----\s+([A-Za-z0-9+/=\s]+?)\s+-----END CERTIFICATE-----\s*$/.exec(value);if(!m)throw Error('Paste one PEM certificate only, never a private key.');try{return Uint8Array.from(atob(m[1].replace(/\s/g,'')),c=>c.charCodeAt(0));}catch{throw Error('Invalid PEM base64.');}}
export function decodeCertificate(bytes,now=Date.now()){
 if(!(bytes instanceof Uint8Array)||!bytes.length||bytes.length>MAX)throw Error('Certificate must be between 1 byte and 1 MB.');
 const top=expect(parse(bytes),48);if(top.end!==bytes.length)fail();const outer=children(bytes,top);if(outer.length!==3)fail();expect(outer[2],3);
 const signatureAlgorithm=algorithm(bytes,outer[1]);const tbs=children(bytes,expect(outer[0],48));let p=0,version=1;
 if(tbs[p]?.tag===160){const v=expect(children(bytes,tbs[p++])[0],2);if(v.bytes.length!==1||v.bytes[0]>2)fail();version=v.bytes[0]+1;}
 const serial=hex(expect(tbs[p++],2).bytes);if(!serial)fail();
 const tbsSignature=algorithm(bytes,tbs[p++]);if(tbsSignature!==signatureAlgorithm)fail();
 const issuer=dn(bytes,tbs[p++]),validity=children(bytes,expect(tbs[p++],48));if(validity.length!==2)fail();
 const notBefore=time(validity[0]),notAfter=time(validity[1]);if(Date.parse(notAfter)<Date.parse(notBefore))fail();
 const subject=dn(bytes,tbs[p++]),spki=children(bytes,expect(tbs[p++],48));if(spki.length!==2)fail();expect(spki[1],3);const publicKeyAlgorithm=algorithm(bytes,spki[0]);const sans=[],extensions=[];
 for(const item of tbs.slice(p)){if(item.tag!==163)continue;const sequences=children(bytes,item);if(sequences.length!==1)fail();for(const ext of children(bytes,expect(sequences[0],48))){const parts=children(bytes,expect(ext,48)),id=oid(parts[0]);const critical=parts[1]?.tag===1;const value=expect(parts[critical?2:1],4);if(parts.length!==(critical?3:2))fail();extensions.push(id+(critical&&parts[1].bytes[0]?' (critical)':''));if(id==='2.5.29.17'){const data=value.bytes,n=expect(parse(data),48);if(n.end!==data.length)fail();for(const san of children(data,n)){let label='',v='';if([129,130,134].includes(san.tag)){label={129:'Email',130:'DNS',134:'URI'}[san.tag];v=decoder.decode(san.bytes);}else if(san.tag===135){label='IP';if(san.bytes.length===4)v=Array.from(san.bytes).join('.');else if(san.bytes.length===16)v=Array.from({length:8},(_,i)=>(san.bytes[i*2]*256+san.bytes[i*2+1]).toString(16)).join(':');else fail();}else{label='Other SAN';v='Tag '+san.tag;}sans.push({type:label,value:v});}}}}
 return {version,serial,issuer,subject,notBefore,notAfter,validity:now<Date.parse(notBefore)?'Not yet valid':now>Date.parse(notAfter)?'Expired':'Within certificate date range',signatureAlgorithm,publicKeyAlgorithm,sans,extensions,trustVerified:false};
}
