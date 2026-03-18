# IKEv1 Main Mode Client

手写实现的 IKEv1 主模式（Main Mode）Phase 1 握手客户端，覆盖前两轮共四个报文（Msg 1–4）。全部报文通过 `struct` 手工序列化，不依赖 Scapy 的自动字段填充，确保 `version`、`flags`、`message_id` 等每个字节精确可控。

## 协议覆盖范围

```
Initiator                          Responder
    |  ── Msg 1: SA Proposal ──>      |   (本实现发送)
    |  <─ Msg 2: SA Response ──       |   (解析 cookie)
    |  ── Msg 3: KE + Nonce ──>       |   (本实现发送)
    |  <─ Msg 4: KE + Nonce ──        |   (接收)
    |        [ Phase 1 完成 ]          |
```

参考规范：RFC 2408 (ISAKMP)、RFC 2409 (IKE)、RFC 3526 (MODP DH Groups)、RFC 4753 (ECP DH Groups)、RFC 3947 (NAT-D)。

## 依赖

```
Python >= 3.10
cryptography       # 仅 GROUP_19 (ECP/ECDH) 需要
```

安装：

```bash
pip install cryptography
```

> MODP 组（GROUP_2 / 5 / 14 / 15 / 16）无需任何第三方库。

## 快速开始

### 最简用法

```python
from ikev1_client import IKEv1Client

client = IKEv1Client(
    src_ip="10.6.67.100",
    target_ip="10.6.68.233",
    src_port=501,
    dst_port=500,
)
client.run()
```

### 使用预置配置

```python
from ikev1_client import IKEv1Client, preset_aes256_sha256_group14

client = IKEv1Client(
    src_ip="10.6.67.100",
    target_ip="10.6.68.233",
    transform=preset_aes256_sha256_group14(),
)
client.run()
```

### 完全自定义协议参数

```python
from ikev1_client import (
    IKEv1Client, SessionConfig, TransformConfig,
    EncryptionAlgorithm, HashAlgorithm, DHGroup, AuthMethod, LifeType,
)

client = IKEv1Client(
    session=SessionConfig(
        src_ip="10.6.67.100",
        target_ip="10.6.68.233",
        src_port=501,
        dst_port=500,
        timeout=10,
        nonce_size=40,
    ),
    transform=TransformConfig(
        encryption=EncryptionAlgorithm.AES_CBC,
        key_length=128,
        hash_algo=HashAlgorithm.SHA256,
        dh_group=DHGroup.GROUP_14,
        auth_method=AuthMethod.PSK,
        life_type=LifeType.SECONDS,
        lifetime=28800,
    ),
)
client.run()
```

### 逐步执行（访问中间状态）

```python
client = IKEv1Client(src_ip="...", target_ip="...")

resp1 = client.step1_sa_exchange()
print("init_cookie:", client.init_cookie.hex())
print("resp_cookie:", client.resp_cookie.hex())

resp2 = client.step2_ke_nonce_exchange()
print("dh_private:", client.dh_private)
print("nonce:",      client.nonce.hex())
```

## 预置配置

| 函数 | 加密 | 哈希 | DH 组 | 认证 | 生命周期 |
|---|---|---|---|---|---|
| `preset_aes128_sha256_group14()` | AES-CBC-128 | SHA-256 | Group 14 (2048-bit) | PSK | 8h |
| `preset_aes256_sha256_group14()` | AES-CBC-256 | SHA-256 | Group 14 (2048-bit) | PSK | 8h |
| `preset_aes128_sha256_group19()` | AES-CBC-128 | SHA-256 | Group 19 (P-256)   | PSK | 8h |
| `preset_3des_sha1_group5()`      | 3DES-CBC    | SHA-1   | Group 5 (1536-bit) | PSK | 24h |

## 支持的协议参数

### 加密算法 `EncryptionAlgorithm`

| 枚举值 | 算法 | RFC |
|---|---|---|
| `DES_CBC` | DES-CBC | RFC 2405 |
| `TRIPLE_DES_CBC` | 3DES-CBC | RFC 2451 |
| `AES_CBC` | AES-CBC（需指定 `key_length`）| RFC 3602 |
| `AES_CTR` | AES-CTR（需指定 `key_length`）| RFC 3686 |

### 哈希算法 `HashAlgorithm`

| 枚举值 | 算法 |
|---|---|
| `MD5` | HMAC-MD5 |
| `SHA1` | HMAC-SHA1 |
| `SHA256` | HMAC-SHA256 |
| `SHA384` | HMAC-SHA384 |
| `SHA512` | HMAC-SHA512 |

### DH 组 `DHGroup`

| 枚举值 | 类型 | 参数 | 公钥长度 |
|---|---|---|---|
| `GROUP_2`  | MODP | 1024-bit | 128 字节 |
| `GROUP_5`  | MODP | 1536-bit | 192 字节 |
| `GROUP_14` | MODP | 2048-bit | 256 字节 |
| `GROUP_15` | MODP | 3072-bit | 384 字节 |
| `GROUP_16` | MODP | 4096-bit | 512 字节 |
| `GROUP_19` | ECP  | NIST P-256 | 64 字节 (x\|\|y) |

> GROUP_19 的私钥类型为 `EllipticCurvePrivateKey` 对象（来自 `cryptography` 库），MODP 组为 `int`，后续派生共享密钥时注意区分。

### 认证方式 `AuthMethod`

| 枚举值 | 方式 |
|---|---|
| `PSK` | Pre-Shared Key |
| `DSS_SIG` | DSS 数字签名 |
| `RSA_SIG` | RSA 数字签名 |

## 代码结构

```
ikev1_client.py
│
├── 枚举层
│   EncryptionAlgorithm / HashAlgorithm / DHGroup / AuthMethod / LifeType / PayloadType
│
├── 参数表
│   _DH_PARAMS   ── MODP 组素数 p、生成元 g、公钥字节数
│   _ECP_PARAMS  ── ECP 组曲线名、坐标字节数
│
├── 配置层 (dataclass)
│   TransformConfig  ── IKEv1 协议协商参数
│   SessionConfig    ── 网络 & 会话参数
│
├── 工具函数 (模块私有, 前缀 _)
│   _pack_payload        ── 通用 ISAKMP payload 封装
│   _pack_isakmp_header  ── RFC 2408 §3.1 固定头，28 字节，全字段显式指定
│   _pack_attr           ── Transform 属性 TV 格式编码
│   _calc_nat_d          ── NAT-D SHA-256 哈希 (RFC 3947)
│   _dh_generate         ── MODP/ECP 密钥生成，按组自动分支
│   _build_transform_payload / _build_proposal_payload / _build_sa_payload
│
├── IKEv1PacketBuilder   ── 包构造，不含 I/O
│   build_msg1_sa        ── MM Msg 1: SA 提议
│   build_msg3_ke_nonce  ── MM Msg 3: KE + Nonce + NAT-D
│
├── IKEv1Transport       ── UDP 收发，不含协议逻辑
│   send_recv
│
└── IKEv1Client          ── 高层入口，组装以上各层
    step1_sa_exchange
    step2_ke_nonce_exchange
    run
```

## 设计说明

**为什么不用 Scapy 构造报文？**

Scapy 的 `ISAKMP()` 在序列化时会自动修改 `version`、`flags`、`message_id` 等字段，导致实际发出的报文与预期不符（例如 `version=0x06`、`flags=0xe9`、`message_id=0x1f501f4`）。本实现全部使用 `struct.pack` 手工构造，每个字节显式控制。

**NAT-D 哈希**

RFC 3947 原文规定使用 SHA-1，但部分实现已升级为 SHA-256（hash 数据长度 32 字节）。本实现按 SHA-256 处理，与抓包结果对齐。

**ECP 公钥格式**

GROUP_19 的 KE payload 传输未压缩公钥去掉 `0x04` 前缀后的 `x‖y`（64 字节），符合 RFC 4753 §3 的规定。
