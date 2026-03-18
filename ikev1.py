"""
IKEv1 Main Mode Client (RFC 2408 / RFC 2409)
全部手写 struct 构造，不使用 Scapy 自动字段，确保 version/flags/message_id 等字段精确可控。
"""

import os
import socket
import struct
import hashlib
import binascii
from dataclasses import dataclass
from enum import IntEnum
from typing import Optional


# ─────────────────────────────────────────────────────────────
#  协议常量枚举
# ─────────────────────────────────────────────────────────────

class EncryptionAlgorithm(IntEnum):
    DES_CBC         = 1
    TRIPLE_DES_CBC  = 5
    AES_CBC         = 7
    AES_CTR         = 9

class HashAlgorithm(IntEnum):
    MD5    = 1
    SHA1   = 2
    SHA256 = 4
    SHA384 = 5
    SHA512 = 6

class DHGroup(IntEnum):
    GROUP_1  = 1
    GROUP_2  = 2
    GROUP_5  = 5
    GROUP_14 = 14
    GROUP_15 = 15
    GROUP_16 = 16
    GROUP_19 = 19  # 256-bit ECP (NIST P-256)

class AuthMethod(IntEnum):
    PSK     = 1
    DSS_SIG = 2
    RSA_SIG = 3

class LifeType(IntEnum):
    SECONDS   = 1
    KILOBYTES = 2

class PayloadType(IntEnum):
    NONE      = 0
    SA        = 1
    PROPOSAL  = 2
    TRANSFORM = 3
    KE        = 4
    NONCE     = 10
    NAT_D     = 20

EXCHANGE_MAIN_MODE = 2
ISAKMP_HDR_LEN     = 28


# ─────────────────────────────────────────────────────────────
#  DH 参数表 (RFC 3526)
# ─────────────────────────────────────────────────────────────

_DH_PARAMS = {
    DHGroup.GROUP_2: {
        'p': int(
            "FFFFFFFFFFFFFFFFC90FDAA22168C234C4C6628B80DC1CD1"
            "29024E088A67CC74020BBEA63B139B22514A08798E3404DD"
            "EF9519B3CD3A431B302B0A6DF25F14374FE1356D6D51C245"
            "E485B576625E7EC6F44C42E9A637ED6B0BFF5CB6F406B7ED"
            "EE386BFB5A899FA5AE9F24117C4B1FE649286651ECE45B3D"
            "C2007CB8A163BF0598DA48361C55D39A69163FA8FD24CF5F"
            "83655D23DCA3AD961C62F356208552BB9ED529077096966D"
            "670C354E4ABC9804F1746C08CA18217C32905E462E36CE3B"
            "E39E772C180E86039B2783A2EC07A28FB5C55DF06F4C52C9"
            "DE2BCBF6955817183995497CEA956AE515D2261898FA0510"
            "15728E5A8AAAC42DAD33170D04507A33A85521ABDF1CBA64"
            "ECFB850458DBEF0A8AEA71575D060C7DB3970F85A6E1E4C7"
            "ABF5AE8CDB0933D71E8C94E04A25619DCEE3D2261AD2EE6B"
            "F12FFA06D98A0864D87602733EC86A64521F2B18177B200C"
            "BBE117577A615D6C770988C0BAD946E208E24FA074E5AB31"
            "43DB5BFCE0FD108E4B82D120A93AD2CAFFFFFFFFFFFFFFFF", 16),
        'g': 2, 'key_bytes': 128,
    },
    DHGroup.GROUP_5: {
        'p': int(
            "FFFFFFFFFFFFFFFFC90FDAA22168C234C4C6628B80DC1CD1"
            "29024E088A67CC74020BBEA63B139B22514A08798E3404DD"
            "EF9519B3CD3A431B302B0A6DF25F14374FE1356D6D51C245"
            "E485B576625E7EC6F44C42E9A637ED6B0BFF5CB6F406B7ED"
            "EE386BFB5A899FA5AE9F24117C4B1FE649286651ECE45B3D"
            "C2007CB8A163BF0598DA48361C55D39A69163FA8FD24CF5F"
            "83655D23DCA3AD961C62F356208552BB9ED529077096966D"
            "670C354E4ABC9804F1746C08CA18217C32905E462E36CE3B"
            "E39E772C180E86039B2783A2EC07A28FB5C55DF06F4C52C9"
            "DE2BCBF6955817183995497CEA956AE515D2261898FA0510"
            "15728E5A8AAAC42DAD33170D04507A33A85521ABDF1CBA64"
            "ECFB850458DBEF0A8AEA71575D060C7DB3970F85A6E1E4C7"
            "ABF5AE8CDB0933D71E8C94E04A25619DCEE3D2261AD2EE6B"
            "F12FFA06D98A0864D87602733EC86A64521F2B18177B200C"
            "BBE117577A615D6C770988C0BAD946E208E24FA074E5AB31"
            "43DB5BFCE0FD108E4B82D120A93AD2CAFFFFFFFFFFFFFFFF", 16),
        'g': 2, 'key_bytes': 192,
    },
    DHGroup.GROUP_14: {
        'p': int(
            "FFFFFFFFFFFFFFFFC90FDAA22168C234C4C6628B80DC1CD1"
            "29024E088A67CC74020BBEA63B139B22514A08798E3404DD"
            "EF9519B3CD3A431B302B0A6DF25F14374FE1356D6D51C245"
            "E485B576625E7EC6F44C42E9A637ED6B0BFF5CB6F406B7ED"
            "EE386BFB5A899FA5AE9F24117C4B1FE649286651ECE45B3D"
            "C2007CB8A163BF0598DA48361C55D39A69163FA8FD24CF5F"
            "83655D23DCA3AD961C62F356208552BB9ED529077096966D"
            "670C354E4ABC9804F1746C08CA18217C32905E462E36CE3B"
            "E39E772C180E86039B2783A2EC07A28FB5C55DF06F4C52C9"
            "DE2BCBF6955817183995497CEA956AE515D2261898FA0510"
            "15728E5A8AACAA68FFFFFFFFFFFFFFFF", 16),
        'g': 2, 'key_bytes': 256,
    },
}


# ECP 参数表 (RFC 4753)
_ECP_PARAMS = {
    DHGroup.GROUP_19: {
        'curve':     'SECP256R1',  # NIST P-256
        'key_bytes': 32,           # x 或 y 各 32 字节，KE payload 传 x||y = 64 字节
    },
}


# ─────────────────────────────────────────────────────────────
#  配置 DataClass
# ─────────────────────────────────────────────────────────────

@dataclass
class TransformConfig:
    encryption:  EncryptionAlgorithm = EncryptionAlgorithm.AES_CBC
    key_length:  int                 = 128
    hash_algo:   HashAlgorithm       = HashAlgorithm.SHA256
    dh_group:    DHGroup             = DHGroup.GROUP_14
    auth_method: AuthMethod          = AuthMethod.PSK
    life_type:   LifeType            = LifeType.SECONDS
    lifetime:    int                 = 28800


@dataclass
class SessionConfig:
    src_ip:     str
    target_ip:  str
    src_port:   int = 500
    dst_port:   int = 500
    timeout:    int = 5
    nonce_size: int = 40


# ─────────────────────────────────────────────────────────────
#  底层工具
# ─────────────────────────────────────────────────────────────

def _pack_payload(next_type: int, data: bytes) -> bytes:
    """通用 ISAKMP payload 封装: next(1) | reserved(1) | length(2) | data"""
    return struct.pack("!BBH", next_type, 0, 4 + len(data)) + data


def _pack_isakmp_header(init_cookie: bytes, resp_cookie: bytes,
                        next_payload: int, total_len: int,
                        message_id: int = 0,
                        version: int = 0x10,
                        flags: int = 0x00) -> bytes:
    """
    RFC 2408 §3.1 ISAKMP 固定头，28 字节。
    所有字段显式指定，不依赖任何库的默认值。
    """
    return (
        init_cookie
        + resp_cookie
        + struct.pack("!B", next_payload)
        + struct.pack("!B", version)
        + struct.pack("!B", EXCHANGE_MAIN_MODE)
        + struct.pack("!B", flags)
        + struct.pack("!I", message_id)
        + struct.pack("!I", total_len)
    )


def _pack_attr(attr_type: int, value: int) -> bytes:
    """
    RFC 2408 §3.3 Transform 属性 TV 格式：
    高位置1表示 TV 模式，2字节 type + 2字节 value。
    """
    return struct.pack("!HH", 0x8000 | attr_type, value)


def _calc_nat_d(init_cookie: bytes, resp_cookie: bytes,
                ip_str: str, port: int) -> bytes:
    ip_bytes   = bytes(map(int, ip_str.split(".")))
    port_bytes = struct.pack("!H", port)
    return hashlib.sha256(init_cookie + resp_cookie + ip_bytes + port_bytes).digest()


def _dh_generate(group: DHGroup) -> tuple[bytes, object]:
    """
    生成 DH/ECDH 公钥 bytes 和私钥。
    - MODP 组：私钥为 int
    - ECP  组：私钥为 EllipticCurvePrivateKey 对象（供后续 ECDH 共享密钥计算使用）
    KE payload 内容：
    - MODP: 公钥大整数，定长 key_bytes 字节
    - ECP : 未压缩公钥去掉 0x04 前缀的 x||y，固定 key_bytes*2 字节
    """
    if group in _ECP_PARAMS:
        from cryptography.hazmat.primitives.asymmetric.ec import (
            generate_private_key, SECP256R1,
        )
        from cryptography.hazmat.primitives.serialization import (
            Encoding, PublicFormat,
        )
        from cryptography.hazmat.backends import default_backend

        curve_map = {'SECP256R1': SECP256R1}
        curve_cls = curve_map[_ECP_PARAMS[group]['curve']]

        private_key = generate_private_key(curve_cls(), default_backend())
        pub_bytes   = private_key.public_key().public_bytes(
            Encoding.X962, PublicFormat.UncompressedPoint
        )
        # 去掉 0x04 前缀，只保留 x||y
        return pub_bytes[1:], private_key
    else:
        params     = _DH_PARAMS[group]
        p, g, klen = params['p'], params['g'], params['key_bytes']
        private    = int.from_bytes(os.urandom(klen), 'big') % (p - 2) + 1
        public     = pow(g, private, p)
        return public.to_bytes(klen, 'big'), private


# ─────────────────────────────────────────────────────────────
#  SA Payload 手工序列化
# ─────────────────────────────────────────────────────────────

def _build_transform_payload(tc: TransformConfig, next_payload: int = 0) -> bytes:
    """
    RFC 2408 §3.3  Transform Payload Body:
      transform_num(1) | transform_id(1) | reserved(2) | attrs...
    """
    attrs  = _pack_attr(1,  int(tc.encryption))
    attrs += _pack_attr(2,  int(tc.hash_algo))
    attrs += _pack_attr(3,  int(tc.auth_method))
    attrs += _pack_attr(4,  int(tc.dh_group))
    attrs += _pack_attr(11, int(tc.life_type))
    attrs += _pack_attr(12, tc.lifetime)
    if tc.encryption in (EncryptionAlgorithm.AES_CBC, EncryptionAlgorithm.AES_CTR):
        attrs += _pack_attr(14, tc.key_length)

    body = struct.pack("!BBH", 1, 1, 0) + attrs   # trans_num=1, trans_id=KEY_IKE(1), reserved=0
    return _pack_payload(next_payload, body)


def _build_proposal_payload(tc: TransformConfig, next_payload: int = 0) -> bytes:
    """
    RFC 2408 §3.4  Proposal Payload Body:
      proposal_num(1) | proto_id(1) | SPI_size(1) | num_transforms(1) | transforms...
    """
    transform_bytes = _build_transform_payload(tc, next_payload=0)
    body = struct.pack("!BBBB", 1, 1, 0, 1) + transform_bytes
    return _pack_payload(next_payload, body)


def _build_sa_payload(tc: TransformConfig, next_payload: int = 0) -> bytes:
    """
    RFC 2408 §3.5  SA Payload Body:
      DOI(4) | Situation(4) | proposals...
    """
    proposal_bytes = _build_proposal_payload(tc, next_payload=0)
    body = struct.pack("!II", 1, 1) + proposal_bytes  # DOI=1 (IPsec), Situation=SIT_IDENTITY_ONLY
    return _pack_payload(next_payload, body)


# ─────────────────────────────────────────────────────────────
#  包构造器
# ─────────────────────────────────────────────────────────────

class IKEv1PacketBuilder:

    def __init__(self, session: SessionConfig, transform: TransformConfig):
        self.session   = session
        self.transform = transform

    def build_msg1_sa(self, init_cookie: Optional[bytes] = None) -> tuple[bytes, bytes]:
        """
        MM Msg 1: SA 提议（纯手写，无 Scapy）。
        返回 (raw_isakmp_bytes, init_cookie)
        """
        if init_cookie is None:
            init_cookie = os.urandom(8)

        sa_bytes  = _build_sa_payload(self.transform, next_payload=0)
        total_len = ISAKMP_HDR_LEN + len(sa_bytes)
        hdr = _pack_isakmp_header(
            init_cookie  = init_cookie,
            resp_cookie  = b"\x00" * 8,
            next_payload = int(PayloadType.SA),
            total_len    = total_len,
            message_id   = 0,
            version      = 0x10,
            flags        = 0x00,
        )
        return hdr + sa_bytes, init_cookie

    def build_msg3_ke_nonce(self,
                            init_cookie: bytes,
                            resp_cookie: bytes) -> tuple[bytes, int, bytes]:
        """
        MM Msg 3: KE + Nonce + NAT-D。
        返回 (raw_isakmp_bytes, dh_private, nonce_data)
        """
        s = self.session

        ke_data, dh_private = _dh_generate(self.transform.dh_group)
        nonce_data          = os.urandom(s.nonce_size)
        nat_d_local         = _calc_nat_d(init_cookie, resp_cookie, s.src_ip,    s.src_port)
        nat_d_remote        = _calc_nat_d(init_cookie, resp_cookie, s.target_ip, s.dst_port)

        # 链：KE(next=Nonce) → Nonce(next=NAT_D) → NAT-D₁(next=NAT_D) → NAT-D₂(next=NONE)
        nat_d2   = _pack_payload(PayloadType.NONE,  nat_d_remote)
        nat_d1   = _pack_payload(PayloadType.NAT_D, nat_d_local)
        nonce    = _pack_payload(PayloadType.NAT_D, nonce_data)
        ke       = _pack_payload(PayloadType.NONCE, ke_data)
        payloads = ke + nonce + nat_d1 + nat_d2

        total_len = ISAKMP_HDR_LEN + len(payloads)
        hdr = _pack_isakmp_header(
            init_cookie  = init_cookie,
            resp_cookie  = resp_cookie,
            next_payload = int(PayloadType.KE),
            total_len    = total_len,
            message_id   = 0,
            version      = 0x10,
            flags        = 0x00,
        )
        return hdr + payloads, dh_private, nonce_data


# ─────────────────────────────────────────────────────────────
#  网络 I/O
# ─────────────────────────────────────────────────────────────

class IKEv1Transport:

    def __init__(self, session: SessionConfig):
        self.session = session

    def send_recv(self, payload: bytes) -> Optional[bytes]:
        s = self.session
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        sock.bind((s.src_ip, s.src_port))
        sock.settimeout(s.timeout)
        try:
            print(f"[→] {len(payload)} bytes → {s.target_ip}:{s.dst_port}")
            sock.sendto(payload, (s.target_ip, s.dst_port))
            data, addr = sock.recvfrom(4096)
            print(f"[←] {len(data)} bytes from {addr}")
            print(f"    HEX: {binascii.hexlify(data).decode()}")
            return data
        except socket.timeout:
            print("[-] Timeout — no response")
            return None
        finally:
            sock.close()


# ─────────────────────────────────────────────────────────────
#  高层 Client
# ─────────────────────────────────────────────────────────────

class IKEv1Client:

    def __init__(self,
                 session:   Optional[SessionConfig]   = None,
                 transform: Optional[TransformConfig] = None,
                 src_ip:    str = "127.0.0.1",
                 target_ip: str = "127.0.0.1",
                 src_port:  int = 500,
                 dst_port:  int = 500):

        self.session   = session or SessionConfig(
            src_ip=src_ip, target_ip=target_ip,
            src_port=src_port, dst_port=dst_port,
        )
        self.transform = transform or TransformConfig()
        self.builder   = IKEv1PacketBuilder(self.session, self.transform)
        self.transport = IKEv1Transport(self.session)

        self.init_cookie: Optional[bytes] = None
        self.resp_cookie: Optional[bytes] = None
        self.dh_private:  Optional[int]   = None
        self.nonce:       Optional[bytes] = None

    def step1_sa_exchange(self) -> Optional[bytes]:
        print("\n[Stage 1] SA Exchange ───────────────────────")
        raw, self.init_cookie = self.builder.build_msg1_sa()
        resp = self.transport.send_recv(raw)
        if resp is None:
            return None
        # init_cookie 来自响应包 [0:8]（对端回填）
        self.resp_cookie = resp[8:16]
        print(f"    init_cookie : {self.init_cookie.hex()}")
        print(f"    resp_cookie : {self.resp_cookie.hex()}")
        return resp

    def step2_ke_nonce_exchange(self) -> Optional[bytes]:
        if not self.init_cookie or not self.resp_cookie:
            raise RuntimeError("Call step1_sa_exchange() first")
        print("\n[Stage 2] KE + Nonce Exchange ───────────────")
        raw, self.dh_private, self.nonce = self.builder.build_msg3_ke_nonce(
            self.init_cookie, self.resp_cookie
        )
        return self.transport.send_recv(raw)

    def run(self) -> bool:
        if self.step1_sa_exchange() is None:
            return False
        if self.step2_ke_nonce_exchange() is None:
            return False
        print("\n[✓] IKEv1 Main Mode Phase 1 (Msg 1–4) completed")
        return True


# ─────────────────────────────────────────────────────────────
#  预置配置
# ─────────────────────────────────────────────────────────────

def preset_aes128_sha256_group14() -> TransformConfig:
    return TransformConfig(
        encryption=EncryptionAlgorithm.AES_CBC, key_length=128,
        hash_algo=HashAlgorithm.SHA256, dh_group=DHGroup.GROUP_14,
        auth_method=AuthMethod.PSK, lifetime=28800,
    )

def preset_aes256_sha256_group14() -> TransformConfig:
    return TransformConfig(
        encryption=EncryptionAlgorithm.AES_CBC, key_length=256,
        hash_algo=HashAlgorithm.SHA256, dh_group=DHGroup.GROUP_14,
        auth_method=AuthMethod.PSK, lifetime=28800,
    )

def preset_aes128_sha256_group19() -> TransformConfig:
    return TransformConfig(
        encryption=EncryptionAlgorithm.AES_CBC, key_length=128,
        hash_algo=HashAlgorithm.SHA256, dh_group=DHGroup.GROUP_19,
        auth_method=AuthMethod.PSK, lifetime=28800,
    )

def preset_3des_sha1_group5() -> TransformConfig:
    return TransformConfig(
        encryption=EncryptionAlgorithm.TRIPLE_DES_CBC,
        hash_algo=HashAlgorithm.SHA1, dh_group=DHGroup.GROUP_5,
        auth_method=AuthMethod.PSK, lifetime=86400,
    )


# ─────────────────────────────────────────────────────────────
#  入口
# ─────────────────────────────────────────────────────────────

if __name__ == "__main__":
    client = IKEv1Client(
        src_ip="10.6.67.100",
        target_ip="10.6.68.233",
        src_port=501,
        dst_port=500,
        transform=preset_aes128_sha256_group19(),
    )
    client.run()