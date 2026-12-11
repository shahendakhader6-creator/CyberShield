import base64, hashlib, json, os, secrets, string, socket, ipaddress, re, datetime
from io import BytesIO
from flask import Flask, render_template, request, jsonify, send_file
from Crypto.Cipher import AES, PKCS1_OAEP
from Crypto.PublicKey import RSA
from Crypto.Signature import pss
from Crypto.Hash import SHA256
from Crypto.Random import get_random_bytes
from Crypto.Util.Padding import pad, unpad

# Optional local .env configuration (kept out of source control / ZIP sharing).
if os.path.exists(os.path.join(os.path.dirname(__file__), ".env")):
    try:
        for _line in open(os.path.join(os.path.dirname(__file__), ".env"), encoding="utf-8"):
            _line=_line.strip()
            if _line and not _line.startswith("#") and "=" in _line:
                _k,_v=_line.split("=",1)
                os.environ.setdefault(_k.strip(),_v.strip().strip('"').strip("'"))
    except OSError:
        pass

app = Flask(__name__)
app.config["MAX_CONTENT_LENGTH"] = 20 * 1024 * 1024

ALPHABET = string.ascii_uppercase

def b64e(data): return base64.b64encode(data).decode("ascii")
def b64d(data): return base64.b64decode(data.encode("ascii"))

def caesar(text, key, decrypt=False):
    shift = int(key) % 26
    if decrypt: shift = -shift
    out = []
    for ch in text:
        if ch.isalpha() and ch.isascii():
            a = ord('A') if ch.isupper() else ord('a')
            out.append(chr((ord(ch)-a+shift) % 26 + a))
        else: out.append(ch)
    return ''.join(out)

def monoalphabetic(text, key, decrypt=False):
    k = ''.join(c.upper() for c in str(key) if c.isalpha() and c.isascii())
    if len(k) != 26 or len(set(k)) != 26:
        raise ValueError("Monoalphabetic Key must contain all 26 English letters exactly once.")
    source = ALPHABET
    target = k
    if decrypt: source, target = target, source
    table = str.maketrans(source + source.lower(), target + target.lower())
    return text.translate(table)

def row_column(text, key, decrypt=False):
    keyword = ''.join(c.upper() for c in str(key) if c.isalpha() and c.isascii())
    if not keyword: raise ValueError("Enter an alphabetic keyword for Row-Column Transposition.")
    order = sorted(range(len(keyword)), key=lambda i: (keyword[i], i))
    cols = len(keyword)
    if not decrypt:
        rows = [text[i:i+cols] for i in range(0, len(text), cols)]
        return ''.join(''.join(row[c] for row in rows if c < len(row)) for c in order)
    n = len(text); base, extra = divmod(n, cols)
    lengths = [base + (1 if c < extra else 0) for c in range(cols)]
    columns = [''] * cols; pos = 0
    for c in order:
        columns[c] = text[pos:pos+lengths[c]]; pos += lengths[c]
    return ''.join(columns[c][r] for r in range(base + (1 if extra else 0)) for c in range(cols) if r < len(columns[c]))

def vigenere(text, key, decrypt=False):
    k = ''.join(c.upper() for c in str(key) if c.isalpha() and c.isascii())
    if not k: raise ValueError("Enter an alphabetic key.")
    out=[]; j=0
    for ch in text:
        if ch.isalpha() and ch.isascii():
            shift=ord(k[j % len(k)])-65
            if decrypt: shift=-shift
            a=ord('A') if ch.isupper() else ord('a')
            out.append(chr((ord(ch)-a+shift)%26+a)); j+=1
        else: out.append(ch)
    return ''.join(out)

def letters(text):
    return ''.join(c.upper() for c in text if c.isalpha() and c.isascii())

def clean_letters(text):
    return ''.join(c.upper() for c in text if c.isalpha() and c.isascii()).replace('J','I')

def playfair_square(key):
    seq=[]
    for c in clean_letters(key) + "ABCDEFGHIKLMNOPQRSTUVWXYZ":
        if c not in seq: seq.append(c)
    return [seq[i:i+5] for i in range(0,25,5)]

def playfair(text, key, decrypt=False):
    grid=playfair_square(key)
    pos={grid[r][c]:(r,c) for r in range(5) for c in range(5)}
    s=clean_letters(text); pairs=[]; i=0
    while i < len(s):
        a=s[i]
        if i+1 >= len(s): b='X' if a!='X' else 'Q'; i+=1
        elif s[i+1] == a: b='X' if a!='X' else 'Q'; i+=1
        else: b=s[i+1]; i+=2
        pairs.append((a,b))
    out=[]; step=-1 if decrypt else 1
    for a,b in pairs:
        ra,ca=pos[a]; rb,cb=pos[b]
        if ra==rb: out.extend([grid[ra][(ca+step)%5],grid[rb][(cb+step)%5]])
        elif ca==cb: out.extend([grid[(ra+step)%5][ca],grid[(rb+step)%5][cb]])
        else: out.extend([grid[ra][cb],grid[rb][ca]])
    return ''.join(out), grid

def rail_fence(text, key, decrypt=False):
    n=int(key)
    if n < 2 or n > 20: raise ValueError("Rails must be between 2 and 20.")
    if n >= len(text): return text
    pattern=list(range(n))+list(range(n-2,0,-1))
    rows=[[] for _ in range(n)]
    if not decrypt:
        for i,ch in enumerate(text): rows[pattern[i%len(pattern)]].append(ch)
        return ''.join(''.join(r) for r in rows)
    counts=[0]*n
    for i in range(len(text)): counts[pattern[i%len(pattern)]]+=1
    chunks=[]; p=0
    for count in counts: chunks.append(list(text[p:p+count])); p+=count
    indexes=[0]*n; out=[]
    for i in range(len(text)):
        row=pattern[i%len(pattern)]; out.append(chunks[row][indexes[row]]); indexes[row]+=1
    return ''.join(out)

def hill_matrix(key):
    vals=[ord(c)-65 for c in letters(key)]
    if len(vals) not in (4,9): raise ValueError("Hill key must contain 4 letters (2x2) or 9 letters (3x3).")
    n=2 if len(vals)==4 else 3
    return [vals[i*n:(i+1)*n] for i in range(n)]

def det2(m): return (m[0][0]*m[1][1]-m[0][1]*m[1][0])%26
def determinant(m):
    if len(m)==2: return det2(m)
    a=m
    return (a[0][0]*(a[1][1]*a[2][2]-a[1][2]*a[2][1])-
            a[0][1]*(a[1][0]*a[2][2]-a[1][2]*a[2][0])+
            a[0][2]*(a[1][0]*a[2][1]-a[1][1]*a[2][0]))%26

def inv_mod(a,m):
    a%=m
    for x in range(1,m):
        if (a*x)%m==1: return x
    raise ValueError("This Hill key is not invertible modulo 26. Choose another key.")

def matrix_inverse_mod(m):
    n=len(m); d=inv_mod(determinant(m),26)
    if n==2:
        adj=[[m[1][1],-m[0][1]],[-m[1][0],m[0][0]]]
    else:
        adj=[]
        for i in range(3):
            row=[]
            for j in range(3):
                minor=[[m[r][c] for c in range(3) if c!=j] for r in range(3) if r!=i]
                co=det2(minor)*((-1)**(i+j))
                row.append(co)
            adj.append(row)
        adj=[list(row) for row in zip(*adj)]
    return [[(d*adj[i][j])%26 for j in range(n)] for i in range(n)]

def hill(text,key,decrypt=False):
    m=hill_matrix(key); n=len(m); s=letters(text)
    if decrypt: m=matrix_inverse_mod(m)
    while len(s)%n: s+='X'
    out=''
    for p in range(0,len(s),n):
        v=[ord(c)-65 for c in s[p:p+n]]
        out+=''.join(chr(sum(m[i][j]*v[j] for j in range(n))%26+65) for i in range(n))
    return out

def otp(text,key,decrypt=False):
    raw=b64d(text.strip()) if decrypt else text.encode("utf-8")
    try: k=b64d(key.strip())
    except Exception: k=key.encode("utf-8")
    if len(k)!=len(raw): raise ValueError(f"One-Time Pad key must be exactly {len(raw)} bytes for this message. Generate a fresh key.")
    result=bytes(a^b for a,b in zip(raw,k))
    return result.decode("utf-8",errors="replace") if decrypt else b64e(result)

def aes_encrypt(text,key):
    k=hashlib.sha256(key.encode()).digest()
    nonce=get_random_bytes(12); cipher=AES.new(k,AES.MODE_GCM,nonce=nonce)
    ciphertext,tag=cipher.encrypt_and_digest(text.encode("utf-8"))
    return "AESGCM:" + b64e(nonce+tag+ciphertext)

def aes_decrypt(token,key):
    if not token.startswith("AESGCM:"): raise ValueError("Invalid AES-GCM token.")
    raw=b64d(token[7:]); nonce,tag,ciphertext=raw[:12],raw[12:28],raw[28:]
    cipher=AES.new(hashlib.sha256(key.encode()).digest(),AES.MODE_GCM,nonce=nonce)
    return cipher.decrypt_and_verify(ciphertext,tag).decode("utf-8")

def import_rsa_key(value):
    """Accept PEM text, escaped-newline PEM, or a Base64-encoded DER key."""
    if isinstance(value, bytes):
        raw = value.strip()
    else:
        text = str(value or "").strip().strip('"').strip("'")
        text = text.replace("\\r\\n", "\\n").replace("\\n", "\n").replace("\\r", "\n")
        text = "\n".join(line.strip() for line in text.splitlines() if line.strip())
        raw = text.encode("ascii", errors="strict")
    if not raw:
        raise ValueError("RSA key is empty. Generate or paste the complete key, including its BEGIN/END lines.")
    try:
        return RSA.import_key(raw)
    except (ValueError, IndexError, TypeError):
        # If the PEM boundary lines were omitted while copying, try the Base64 DER body.
        body = re.sub(rb"-----BEGIN [^-]+-----|-----END [^-]+-----|\s+", b"", raw)
        try:
            return RSA.import_key(base64.b64decode(body, validate=True))
        except Exception:
            raise ValueError("Invalid RSA key. Generate a fresh pair and use the complete PUBLIC or PRIVATE key, including BEGIN/END lines.")

def rsa_encrypt(text,pub_pem):
    key=import_rsa_key(pub_pem)
    if key.has_private():
        key=key.publickey()
    return "RSA:" + b64e(PKCS1_OAEP.new(key).encrypt(text.encode("utf-8")))

def rsa_decrypt(token,priv_pem):
    key=import_rsa_key(priv_pem)
    if not key.has_private():
        raise ValueError("A PRIVATE key is required for RSA decryption. Select Decrypt and use the private key.")
    if not token.startswith("RSA:"): raise ValueError("Invalid RSA ciphertext. It must start with RSA:.")
    return PKCS1_OAEP.new(key).decrypt(b64d(token[4:])).decode("utf-8")

def jefferson(text,key,decrypt=False):
    # Educational 10-wheel Jefferson-style disk with a fixed reproducible wheel order.
    wheels = [
      "PHQGIUMEAYLNOFDXJKRCVSTZWB","ABCEIGDJFVUYMHTQKZOLRXSPWN",
      "JGDQOXUSCAMIFRVTPNEWKBLZYH","NTZPSFBOKMWRCJDIVLAEYUXHGQ",
      "JICLQXWENFTZOSMVGRAKPYBUHD","QWERTYUIOPASDFGHJKLZXCVBNM",
      "XPLTDSHAFKJCGVBNMZQWERYUIO","MNBVCXZLKJHGFDSAPOIUYTREWQ",
      "KJHGFDSAMNBVCXZPOIUYTREWQL","ZYXWVUTSRQPONMLKJIHGFEDCBA"
    ]
    shift=int(key)%26
    s=''.join(c.upper() for c in text if c.isalpha() and c.isascii())
    out=''
    for i,ch in enumerate(s):
        wheel=wheels[i%len(wheels)]
        idx=wheel.index(ch)
        out+=wheel[(idx+shift)%26] if not decrypt else wheel[(idx-shift)%26]
    return out

def run_cipher(algorithm,text,key,mode):
    dec=(mode=="decrypt")
    if algorithm in ("sha256","sha512"):
        return {"result":hashlib.new(algorithm,text.encode("utf-8")).hexdigest()}
    if algorithm=="caesar": return {"result":caesar(text,key,dec)}
    if algorithm=="mono": return {"result":monoalphabetic(text,key,dec)}
    if algorithm=="rowcol": return {"result":row_column(text,key,dec)}
    if algorithm=="vigenere": return {"result":vigenere(text,key,dec)}
    if algorithm=="playfair":
        result,grid=playfair(text,key,dec)
        return {"result":result,"matrix":grid}
    if algorithm=="railfence": return {"result":rail_fence(text,key,dec)}
    if algorithm=="hill": return {"result":hill(text,key,dec)}
    if algorithm=="otp": return {"result":otp(text,key,dec)}
    if algorithm=="aes":
        return {"result":aes_decrypt(text,key) if dec else aes_encrypt(text,key)}
    if algorithm=="rsa":
        return {"result":rsa_decrypt(text,key) if dec else rsa_encrypt(text,key)}
    if algorithm=="jefferson": return {"result":jefferson(text,key,dec)}
    raise ValueError("Select a supported cipher.")


# --- AES-128 educational round visualizer (FIPS-197 block operations) ---
SBOX = [
0x63,0x7c,0x77,0x7b,0xf2,0x6b,0x6f,0xc5,0x30,0x01,0x67,0x2b,0xfe,0xd7,0xab,0x76,
0xca,0x82,0xc9,0x7d,0xfa,0x59,0x47,0xf0,0xad,0xd4,0xa2,0xaf,0x9c,0xa4,0x72,0xc0,
0xb7,0xfd,0x93,0x26,0x36,0x3f,0xf7,0xcc,0x34,0xa5,0xe5,0xf1,0x71,0xd8,0x31,0x15,
0x04,0xc7,0x23,0xc3,0x18,0x96,0x05,0x9a,0x07,0x12,0x80,0xe2,0xeb,0x27,0xb2,0x75,
0x09,0x83,0x2c,0x1a,0x1b,0x6e,0x5a,0xa0,0x52,0x3b,0xd6,0xb3,0x29,0xe3,0x2f,0x84,
0x53,0xd1,0x00,0xed,0x20,0xfc,0xb1,0x5b,0x6a,0xcb,0xbe,0x39,0x4a,0x4c,0x58,0xcf,
0xd0,0xef,0xaa,0xfb,0x43,0x4d,0x33,0x85,0x45,0xf9,0x02,0x7f,0x50,0x3c,0x9f,0xa8,
0x51,0xa3,0x40,0x8f,0x92,0x9d,0x38,0xf5,0xbc,0xb6,0xda,0x21,0x10,0xff,0xf3,0xd2,0xcd,
0x0c,0x13,0xec,0x5f,0x97,0x44,0x17,0xc4,0xa7,0x7e,0x3d,0x64,0x5d,0x19,0x73,0x60,
0x81,0x4f,0xdc,0x22,0x2a,0x90,0x88,0x46,0xee,0xb8,0x14,0xde,0x5e,0x0b,0xdb,0xe0,
0x32,0x3a,0x0a,0x49,0x06,0x24,0x5c,0xc2,0xd3,0xac,0x62,0x91,0x95,0xe4,0x79,0xe7,
0xc8,0x37,0x6d,0x8d,0xd5,0x4e,0xa9,0x6c,0x56,0xf4,0xea,0x65,0x7a,0xae,0x08,0xba,
0x78,0x25,0x2e,0x1c,0xa6,0xb4,0xc6,0xe8,0xdd,0x74,0x1f,0x4b,0xbd,0x8b,0x8a,0x70,
0x3e,0xb5,0x66,0x48,0x03,0xf6,0x0e,0x61,0x35,0x57,0xb9,0x86,0xc1,0x1d,0x9e,0xe1,
0xf8,0x98,0x11,0x69,0xd9,0x8e,0x94,0x9b,0x1e,0x87,0xe9,0xce,0x55,0x28,0xdf,0x8c,
0xa1,0x89,0x0d,0xbf,0xe6,0x42,0x68,0x41,0x99,0x2d,0x0f,0xb0,0x54,0xbb,0x16]
INV_SBOX = [0]*256
for _i,_v in enumerate(SBOX): INV_SBOX[_v]=_i

def _gm(a,b):
    out=0
    for _ in range(8):
        if b&1: out^=a
        hi=a&0x80; a=(a<<1)&255
        if hi: a^=0x1b
        b>>=1
    return out

def _key_expand(key):
    w=[list(key[i:i+4]) for i in range(0,16,4)]; rcon=1
    for i in range(4,44):
        t=w[i-1][:]
        if i%4==0:
            t=t[1:]+t[:1]; t=[SBOX[x] for x in t]; t[0]^=rcon; rcon=_gm(rcon,2)
        w.append([w[i-4][j]^t[j] for j in range(4)])
    return [sum(w[4*r:4*r+4],[]) for r in range(11)]

def _state(b): return [[b[4*c+r] for c in range(4)] for r in range(4)]
def _flat(s): return bytes(s[r][c] for c in range(4) for r in range(4))
def _add(s,k):
    b=_state(k); return [[s[r][c]^b[r][c] for c in range(4)] for r in range(4)]
def _sub(s,box): return [[box[x] for x in row] for row in s]
def _shift(s): return [row[r:]+row[:r] for r,row in enumerate(s)]
def _inv_shift(s): return [row[(4-r)%4:]+row[:(4-r)%4] for r,row in enumerate(s)]
def _inv_mix(s):
    o=[[0]*4 for _ in range(4)]
    for c in range(4):
        a=[s[r][c] for r in range(4)]
        o[0][c]=_gm(a[0],14)^_gm(a[1],11)^_gm(a[2],13)^_gm(a[3],9)
        o[1][c]=_gm(a[0],9)^_gm(a[1],14)^_gm(a[2],11)^_gm(a[3],13)
        o[2][c]=_gm(a[0],13)^_gm(a[1],9)^_gm(a[2],14)^_gm(a[3],11)
        o[3][c]=_gm(a[0],11)^_gm(a[1],13)^_gm(a[2],9)^_gm(a[3],14)
    return o

def _mix(s):
    o=[[0]*4 for _ in range(4)]
    for c in range(4):
        a=[s[r][c] for r in range(4)]
        o[0][c]=_gm(a[0],2)^_gm(a[1],3)^a[2]^a[3]
        o[1][c]=a[0]^_gm(a[1],2)^_gm(a[2],3)^a[3]
        o[2][c]=a[0]^a[1]^_gm(a[2],2)^_gm(a[3],3)
        o[3][c]=_gm(a[0],3)^a[1]^a[2]^_gm(a[3],2)
    return o

def aes_trace_api(data):
    try:
        block=bytes.fromhex(data.get('plaintext_hex','')); key=bytes.fromhex(data.get('key_hex',''))
        mode=data.get('mode','encrypt')
        if len(block)!=16: raise ValueError('Input block must be exactly 16 bytes (32 hexadecimal characters).')
        if len(key)!=16: raise ValueError('AES-128 Key must be exactly 16 bytes (32 hexadecimal characters).')
        if mode not in ('encrypt','decrypt'): raise ValueError('Choose Encrypt or Decrypt.')
        keys=_key_expand(key); s=_state(block); steps=[]
        def add(label,why): steps.append({'label':label,'why':why,'matrix':[[f'{x:02X}' for x in row] for row in s]})
        if mode=='encrypt':
            s=_add(s,keys[0]); add('Initial AddRoundKey','XOR each State byte with the corresponding byte of the original Key.')
            for rnd in range(1,10):
                s=_sub(s,SBOX); add(f'Round {rnd}: SubBytes','Each byte is replaced using the nonlinear AES S-box.')
                s=_shift(s); add(f'Round {rnd}: ShiftRows','Rows are cyclically shifted left by 0, 1, 2, and 3 byte positions.')
                s=_mix(s); add(f'Round {rnd}: MixColumns','Each column is mixed using matrix multiplication in GF(2^8).')
                s=_add(s,keys[rnd]); add(f'Round {rnd}: AddRoundKey',f'XOR the State with round key {rnd}.')
            s=_sub(s,SBOX); add('Round 10: SubBytes','Final round begins with S-box substitution.')
            s=_shift(s); add('Round 10: ShiftRows','Final round shifts the four State rows.')
            s=_add(s,keys[10]); add('Round 10: AddRoundKey','Final round XOR with round key 10; MixColumns is intentionally omitted.')
            result_label='ciphertext_hex'
        else:
            s=_add(s,keys[10]); add('Initial AddRoundKey','Start decryption by XORing the Ciphertext State with round key 10.')
            for rnd in range(9,0,-1):
                s=_inv_shift(s); add(f'Round {rnd}: InvShiftRows','Rotate State rows right by 0, 1, 2, and 3 byte positions.')
                s=_sub(s,INV_SBOX); add(f'Round {rnd}: InvSubBytes','Apply the inverse AES S-box to each State byte.')
                s=_add(s,keys[rnd]); add(f'Round {rnd}: AddRoundKey',f'XOR the State with round key {rnd}.')
                s=_inv_mix(s); add(f'Round {rnd}: InvMixColumns','Apply the inverse MixColumns matrix in GF(2^8).')
            s=_inv_shift(s); add('Final: InvShiftRows','Undo the final row rotation.')
            s=_sub(s,INV_SBOX); add('Final: InvSubBytes','Apply the inverse S-box.')
            s=_add(s,keys[0]); add('Final: AddRoundKey','XOR with the original Key to recover the Plaintext block.')
            result_label='plaintext_hex'
        return {'ok':True,'steps':steps,result_label:_flat(s).hex().upper(),'round_keys':[bytes(k).hex().upper() for k in keys], 'mode':mode,'note':f'AES-128 single-block educational {mode} trace. No padding or mode of operation is applied in this visualizer.'}
    except ValueError as e: return {'ok':False,'error':str(e)}

@app.route("/")
def index(): return render_template("index.html")

@app.route("/api/aes/trace", methods=["POST"])
def aes_trace():
    return jsonify(aes_trace_api(request.get_json(force=True)))

@app.route("/api/cipher",methods=["POST"])
def cipher_api():
    try:
        d=request.get_json(force=True)
        result=run_cipher(d["algorithm"],d.get("text",""),d.get("key",""),d.get("mode","encrypt"))
        return jsonify({"ok":True,**result})
    except Exception as e: return jsonify({"ok":False,"error":str(e)}),400

@app.route("/api/url-analyze",methods=["POST"])
def url_analyze():
    from urllib.parse import urlsplit
    d=request.get_json(force=True); raw=str(d.get("url", "")).strip()
    if not raw or len(raw)>2048: return jsonify({"ok":False,"error":"Enter a URL up to 2048 characters."}),400
    candidate=raw if "://" in raw else "https://"+raw
    try:
        parts=urlsplit(candidate); host=(parts.hostname or "").lower()
        if not host: raise ValueError()
    except Exception: return jsonify({"ok":False,"error":"The URL format is invalid. Enter a full domain or URL."}),400
    findings=[]; score=0
    def flag(points,msg):
        nonlocal score
        score+=points; findings.append(msg)
    if parts.scheme.lower()!="https": flag(15,"The link does not use HTTPS.")
    if "@" in parts.netloc: flag(25,"The @ symbol can hide the real destination host.")
    if host.startswith("xn--") or ".xn--" in host: flag(20,"The domain contains punycode, which can be used for look-alike domains.")
    try:
        ipaddress.ip_address(host); flag(20,"The destination is an IP address rather than a normal domain name.")
    except ValueError: pass
    if len(host)>45: flag(10,"The hostname is unusually long.")
    if host.count("-")>=3: flag(10,"The hostname contains several hyphens.")
    suspicious=("login","verify","account","secure","update","password","wallet","banking","signin","confirm")
    if any(x in (host+parts.path).lower() for x in suspicious): flag(10,"The URL contains words commonly used in credential-harvesting lures.")
    if len(parts.query)>120: flag(10,"The URL has an unusually long query string.")
    if parts.scheme.lower() not in ("http","https"): flag(25,"The URL uses a non-web protocol.")
    score=min(score,100)
    if not findings: findings.append("No common structural phishing indicators were detected. This does not prove the site is safe.")
    level="High" if score>=50 else "Medium" if score>=25 else "Low"
    return jsonify({"ok":True,"score":score,"risk":level,"summary":"This is a heuristic assessment based on URL structure, not a reputation or malware database lookup.","findings":findings})

@app.route("/api/attack",methods=["POST"])
def attack():
    t=request.get_json(force=True).get("text","")
    return jsonify({"ok":True,"candidates":[{"shift":s,"text":caesar(t,s,True)} for s in range(26)]})

@app.route("/api/challenge")
def challenge():
    n=secrets.randbelow(25)+1
    return jsonify({"ok":True,"ciphertext":caesar("SECURITY",n),"answer":n,"hint":"The word is about protection."})

@app.route("/api/password/generate",methods=["POST"])
def password_generate():
    d=request.get_json(force=True)
    sets=[s for k,s in (("lowercase",string.ascii_lowercase),("uppercase",string.ascii_uppercase),("digits",string.digits),("symbols","!@#$%^&*()-_=+?")) if d.get(k)]
    n=max(12,min(64,int(d.get("length") or 20)))
    if not sets: return jsonify({"ok":False,"error":"Select at least one character type."}),400
    chars=[secrets.choice(s) for s in sets]+[secrets.choice("".join(sets)) for _ in range(n-len(sets))]
    secrets.SystemRandom().shuffle(chars)
    return jsonify({"ok":True,"password":"".join(chars)})

@app.route("/api/hash",methods=["POST"])
def hash_api():
    d=request.get_json(force=True); text=d.get("text","").encode()
    algo=d.get("algorithm","sha256")
    if algo not in ("sha256","sha512"): return jsonify({"ok":False,"error":"Unsupported hash."}),400
    return jsonify({"ok":True,"digest":hashlib.new(algo,text).hexdigest()})

@app.route("/api/rsa-keys",methods=["POST"])
def rsa_keys():
    key=RSA.generate(2048)
    return jsonify({"ok":True,"public":key.publickey().export_key().decode(),"private":key.export_key().decode()})

@app.route("/api/otp-key",methods=["POST"])
def otp_key():
    n=len(request.get_json(force=True).get("text","").encode())
    return jsonify({"ok":True,"key":b64e(get_random_bytes(n)),"bytes":n})

@app.route("/api/hybrid",methods=["POST"])
def hybrid():
    try:
        d=request.get_json(force=True); content=d.get("text","").encode()
        aeskey=get_random_bytes(32); nonce=get_random_bytes(12)
        c=AES.new(aeskey,AES.MODE_GCM,nonce=nonce); ciphertext,tag=c.encrypt_and_digest(content)
        pub=import_rsa_key(d["public"])
        wrapped=PKCS1_OAEP.new(pub).encrypt(aeskey)
        package={"wrapped_key":b64e(wrapped),"nonce":b64e(nonce),"tag":b64e(tag),"ciphertext":b64e(ciphertext)}
        return jsonify({"ok":True,"package":json.dumps(package,indent=2)})
    except Exception as e: return jsonify({"ok":False,"error":str(e)}),400

@app.route("/api/hybrid/open",methods=["POST"])
def hybrid_open():
    try:
        d=request.get_json(force=True); p=json.loads(d["package"]); priv=import_rsa_key(d["private"])
        aeskey=PKCS1_OAEP.new(priv).decrypt(b64d(p["wrapped_key"]))
        c=AES.new(aeskey,AES.MODE_GCM,nonce=b64d(p["nonce"]))
        plain=c.decrypt_and_verify(b64d(p["ciphertext"]),b64d(p["tag"]))
        return jsonify({"ok":True,"text":plain.decode("utf-8")})
    except Exception as e: return jsonify({"ok":False,"error":str(e)}),400



if __name__ == "__main__":
    app.run(host="0.0.0.0", port=int(os.environ.get("PORT", 5001)), debug=False, use_reloader=False)
