# Independent reference implementation, kept for the
# cross-implementation interop tests in tests/test_interop.py.
"""Pure-Python secp256k1 + Bitcoin compact signed-message signatures.

Security invariants: private scalars are range-checked; RFC6979 nonce generation is
used; signatures are low-S; recovery id is adjusted when S is normalized; recovered
keys are checked against the HASH160 committed in supported scriptPubKeys.

WARNING: Python big integers and this implementation are not constant-time. Use
only for verification/interoperability/testing, never as a hardened key signer.
"""
from __future__ import annotations
import hashlib, hmac

P = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEFFFFFC2F
N = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141
G = (0x79BE667EF9DCBBAC55A06295CE870B07029BFCDB2DCE28D959F2815B16F81798,
     0x483ADA7726A3C4655DA4FBFC0E1108A8FD17B448A68554199C47D08FFB10D4B8)
Point = tuple[int,int] | None

class SignatureError(ValueError): pass

def sha256(b: bytes) -> bytes: return hashlib.sha256(b).digest()
def hash256(b: bytes) -> bytes: return sha256(sha256(b))
def hash160(b: bytes) -> bytes: return hashlib.new("ripemd160", sha256(b)).digest()

def inv(x: int, m: int) -> int:
    if x % m == 0: raise ZeroDivisionError("inverse of zero")
    return pow(x, -1, m)

def point_add(a: Point, b: Point) -> Point:
    if a is None: return b
    if b is None: return a
    x1,y1=a; x2,y2=b
    if x1 == x2 and (y1+y2) % P == 0: return None
    if a == b:
        if y1 == 0: return None
        lam = (3*x1*x1) * inv(2*y1, P) % P
    else: lam = (y2-y1) * inv(x2-x1, P) % P
    x3=(lam*lam-x1-x2)%P; y3=(lam*(x1-x3)-y1)%P
    return x3,y3

def point_mul(k: int, point: Point = G) -> Point:
    if point is None or k % N == 0: return None
    if k < 0: return point_mul(-k, (point[0], (-point[1])%P))
    result=None; addend=point
    while k:
        if k&1: result=point_add(result,addend)
        addend=point_add(addend,addend); k >>= 1
    return result

def serialize_pubkey(q: Point, compressed: bool = True) -> bytes:
    if q is None: raise SignatureError("point at infinity")
    x,y=q
    if compressed: return bytes([2+(y&1)]) + x.to_bytes(32,"big")
    return b"\x04"+x.to_bytes(32,"big")+y.to_bytes(32,"big")

def parse_pubkey(raw: bytes) -> Point:
    if len(raw)==33 and raw[0] in (2,3):
        x=int.from_bytes(raw[1:],"big")
        if x>=P: raise SignatureError("invalid public key")
        y=pow((x*x*x+7)%P,(P+1)//4,P)
        if y*y%P != (x*x*x+7)%P: raise SignatureError("not on curve")
        if (y&1)!=(raw[0]&1): y=P-y
        q=(x,y)
    elif len(raw)==65 and raw[0]==4:
        x=int.from_bytes(raw[1:33],"big"); y=int.from_bytes(raw[33:],"big")
        if x>=P or y>=P or (y*y-x*x*x-7)%P: raise SignatureError("invalid public key")
        q=(x,y)
    else: raise SignatureError("invalid public-key encoding")
    if point_mul(N,q) is not None: raise SignatureError("public key not in subgroup")
    return q

def _bits2int(b: bytes) -> int:
    v=int.from_bytes(b,"big"); excess=len(b)*8-N.bit_length()
    return v>>excess if excess>0 else v

def rfc6979_k(priv: int, digest: bytes) -> int:
    """RFC 6979 section 3.2, HMAC-SHA256, secp256k1."""
    if not 1<=priv<N: raise SignatureError("private key out of range")
    x=priv.to_bytes(32,"big"); h1=(_bits2int(digest)%N).to_bytes(32,"big")
    v=b"\x01"*32; k=b"\x00"*32
    k=hmac.new(k,v+b"\x00"+x+h1,hashlib.sha256).digest(); v=hmac.new(k,v,hashlib.sha256).digest()
    k=hmac.new(k,v+b"\x01"+x+h1,hashlib.sha256).digest(); v=hmac.new(k,v,hashlib.sha256).digest()
    while True:
        v=hmac.new(k,v,hashlib.sha256).digest(); candidate=_bits2int(v)
        if 1<=candidate<N: return candidate
        k=hmac.new(k,v+b"\x00",hashlib.sha256).digest(); v=hmac.new(k,v,hashlib.sha256).digest()

def ecdsa_sign_digest(priv: int, digest: bytes) -> tuple[int,int,int]:
    if not 1<=priv<N: raise SignatureError("private key out of range")
    z=_bits2int(digest); k=rfc6979_k(priv,digest); rpoint=point_mul(k)
    assert rpoint is not None
    rpoint_x,rpoint_y=rpoint; r=rpoint_x%N
    if r==0: raise SignatureError("RFC6979 produced zero r")
    s=inv(k,N)*(z+r*priv)%N
    if s==0: raise SignatureError("RFC6979 produced zero s")
    recid=(2 if rpoint_x>=N else 0) | (rpoint_y&1)
    if s>N//2:
        s=N-s; recid ^= 1
    return r,s,recid

def ecdsa_verify_digest(pub: Point, digest: bytes, r: int, s: int) -> bool:
    if pub is None or not (1<=r<N and 1<=s<N): return False
    z=_bits2int(digest); w=inv(s,N); p=point_add(point_mul(z*w%N),point_mul(r*w%N,pub))
    return p is not None and p[0]%N==r

def recover_pubkey(digest: bytes, r: int, s: int, recid: int) -> Point:
    if not (1<=r<N and 1<=s<N and 0<=recid<=3): raise SignatureError("invalid signature/recovery id")
    x=r+(recid>>1)*N
    if x>=P: raise SignatureError("recovery x out of range")
    alpha=(pow(x,3,P)+7)%P; beta=pow(alpha,(P+1)//4,P)
    if beta*beta%P != alpha: raise SignatureError("invalid recovery point")
    y=beta if (beta&1)==(recid&1) else P-beta
    R=(x,y)
    if point_mul(N,R) is not None: raise SignatureError("invalid recovery point order")
    z=_bits2int(digest)%N
    q=point_mul(inv(r,N), point_add(point_mul(s,R), point_mul((-z)%N,G)))
    if q is None or not ecdsa_verify_digest(q,digest,r,s): raise SignatureError("recovered key invalid")
    return q

def _varint(n: int) -> bytes:
    if n<0: raise ValueError("negative varint")
    if n<0xfd: return bytes([n])
    if n<=0xffff: return b"\xfd"+n.to_bytes(2,"little")
    if n<=0xffffffff: return b"\xfe"+n.to_bytes(4,"little")
    return b"\xff"+n.to_bytes(8,"little")

BITCOIN_MESSAGE_MAGIC=b"Bitcoin Signed Message:\n"
def bitcoin_message_digest(message: bytes) -> bytes:
    """Bitcoin Core message hash: varint(magic length)||magic||varint(msg len)||msg."""
    payload=_varint(len(BITCOIN_MESSAGE_MAGIC))+BITCOIN_MESSAGE_MAGIC+_varint(len(message))+message
    return hash256(payload)

def sign_compact_message(priv: int, message: bytes, compressed: bool = True) -> bytes:
    """Return Bitcoin's 65-byte compact signature (header + r32 + s32)."""
    digest=bitcoin_message_digest(message); r,s,recid=ecdsa_sign_digest(priv,digest)
    header=27+recid+(4 if compressed else 0)
    return bytes([header])+r.to_bytes(32,"big")+s.to_bytes(32,"big")

def recover_compact_message(message: bytes, compact: bytes) -> tuple[Point,bool]:
    if len(compact)!=65: raise SignatureError("compact signature must be 65 bytes")
    header=compact[0]
    if not 27<=header<=34: raise SignatureError("invalid compact signature header")
    h=header-27; compressed=bool(h&4); recid=h&3
    r=int.from_bytes(compact[1:33],"big"); s=int.from_bytes(compact[33:],"big")
    if s>N//2: raise SignatureError("non-low-S compact signature")
    return recover_pubkey(bitcoin_message_digest(message),r,s,recid),compressed

# Base58Check for P2PKH address output.
_B58=b"123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"
def base58check(payload: bytes) -> str:
    raw=payload+hash256(payload)[:4]; zeros=len(raw)-len(raw.lstrip(b"\x00")); n=int.from_bytes(raw,"big"); out=b""
    while n: n,r=divmod(n,58); out=bytes([_B58[r]])+out
    return (b"1"*zeros+out).decode("ascii")

def p2pkh_address(pub: Point, network: str, compressed: bool=True) -> str:
    version={"mainnet":0x00,"testnet":0x6f,"signet":0x6f,"regtest":0x6f}.get(network)
    if version is None: raise ValueError("unsupported Bitcoin network")
    return base58check(bytes([version])+hash160(serialize_pubkey(pub,compressed)))

def match_script_pubkey(pub: Point, compressed: bool, script_pubkey: bytes) -> bool:
    """Match only P2PKH (76a914{20}88ac) and P2WPKH (0014{20}) key hashes.

    P2WSH/P2SH/Taproot/multisig require policy-specific authorization and are
    deliberately rejected rather than treated as single-key ownership.
    """
    h=hash160(serialize_pubkey(pub,compressed))
    if len(script_pubkey)==25 and script_pubkey[:3]==b"\x76\xa9\x14" and script_pubkey[-2:]==b"\x88\xac":
        return script_pubkey[3:23]==h
    if len(script_pubkey)==22 and script_pubkey[:2]==b"\x00\x14":
        return compressed and script_pubkey[2:]==h
    return False

def verify_compact_message_for_script(message: bytes, compact: bytes, script_pubkey: bytes) -> Point:
    """Recover signer and require its HASH160 to match a supported scriptPubKey."""
    pub,compressed=recover_compact_message(message,compact)
    if not match_script_pubkey(pub,compressed,script_pubkey):
        raise SignatureError("recovered key does not authorize supported scriptPubKey")
    return pub
