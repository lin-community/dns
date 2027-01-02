# dns

[English](README.md) | 简体中文

纯 Lin 实现的 **RFC 1035** DNS 报文编解码库（Sans-IO）与目标门控（`BuildTarget.HAS_NET`）客户端，支持 **UDP**（默认 4096 B 接收缓冲、可选 EDNS0 `OPT` 记录、遇 `TC=1` 自动回退 TCP）、**DNS-over-TCP**（RFC 1035 §4.2.2）、**DNS-over-TLS**（RFC 7858）与 **DNS-over-HTTPS**（RFC 8484 POST `application/dns-message`）。基于 [`lin-community/tls`](https://github.com/lin-community/tls)，零 `std.ffi`/`core.ffi`/`@Extern`/`@Link`（`[pure]`）。

## 核心特性

- **纯 Sans-IO RFC 1035 编解码器**（`errors.lin`、`types.lin`、`codec.lin`、`codec_query.lin`、`codec_compress.lin`、`codec_name.lin`、`codec_decode.lin`）：
  - 零 I/O、零系统时钟、零全局可变状态、零 `unsafe`
  - 支持记录类型：`A`、`AAAA`、`CNAME`、`MX`、`TXT`（多段 character-string）、`SRV`、`PTR`、`NS`、`OPT`（EDNS0），以及保留未知类型的 `RecordData.Raw`
  - 严格压缩指针环检测（自指、互指、多跳环）与栈上已访问偏移表，默认 `maxPointerJumps = 16` 防 DoS
  - 分配前硬预算（`DnsLimits`）：`maxPacketBytes`（默认 `65535`）、`maxPointerJumps`（默认 `16`）、`maxRecords`（默认 `1024`），在 `List.WithCapacity` 之前强制校验
  - 编解码双向校验标签长度 `<= 63 B`、域名线格式总长 `<= 255 B`；拒绝保留标签位（`01`/`10`）、控制/空字节、空内部标签及指向 12 字节报文头的指针
  - 内置 RFC 5952 IPv6 压缩格式化（`FormatIpv6`）与 IPv4 格式化（`FormatIpv4`）
  - 内置 RFC 1035 §4.2.2 2 字节大端 TCP/DoT 分帧函数（`FrameTcpMessage`、`DecodeTcpLength`）
- **防欺骗与防缓存投毒校验**：
  - `ValidateResponse` / `DnsMessage.ValidateResponseFor` 强制校验 **`QR == 1`**、**`txid` 匹配**及单条回显 **`Question` 完全一致**（ASCII 大小写不敏感、忽略末尾点）
  - UDP 客户端同时校验应答来源 IP 与端口与目标服务端一致
- **客户端传输层**（`client.lin`、`client_net.lin`、`client_batch.lin`，`@file:When(BuildTarget.HAS_NET)`）：
  - `QueryUdp`：CSPRNG 随机 `txid`、默认 4096 B 接收缓冲、可选 EDNS0 `OPT` 记录、超时重试，遇 `TC=1` 自动回退 TCP
  - `QueryTcp`：RFC 1035 §4.2.2 2 字节长度前缀 TCP 查询
  - `QueryDot`：RFC 7858 DNS-over-TLS（默认端口 `853`），默认严格校验 TLS 1.3 证书链与主机名
  - `QueryDoh`：RFC 8484 `POST application/dns-message`；拒绝明文 `http://`，默认严格校验 HTTP `200`、`Content-Type` 与 TLS 证书/主机名

## 快速上手

### Sans-IO 编解码

```lin
import dns

let query = try dns.EncodeQuery(0x1234u16, "example.com", .A)
let msg = try dns.DecodeMessage(responseBytes.AsSlice())
try msg.ValidateResponseFor(0x1234u16, dns.DnsQuestion.New("example.com", .A))
for rr in msg.answers {
	if let .Some(ip) = rr.FormatIp() {
		Println(rr.name + " -> " + ip)
	}
}
```

### UDP / DoT / DoH 客户端

```lin
import dns
import tls

let client = dns.DnsClient.NewWithOptions(dns.DnsClientOptions{
	timeoutMs: 5000
	maxRetries: 1
	ednsUdpSize: 4096
})

// UDP（遇 TC=1 自动回退 TCP）
let udpResp = try client.QueryUdp("127.0.0.1:5353", "example.com", .A)

// DoT（RFC 7858，默认开启严格证书/主机名校验）
var tlsCfg = tls.TlsClientConfig.Default()
try tlsCfg.AddRootCaPem(caPem) // 可选：追加自定义根证书 PEM
let dotClient = client.WithTlsConfig(tlsCfg)
let dotResp = try dotClient.QueryDot("dns.example.com:853", "example.com", .AAAA)

// DoH（RFC 8484 POST application/dns-message）
let dohResp = try dotClient.QueryDoh("https://dns.example.com/dns-query", "example.com", .SRV)
```

若使用 IP 字面量连接自定义证书的 DoT/DoH 服务端，可通过 `tlsCfg.serverName` 指定 SNI 与证书校验主机名。

## 导出契约

- **错误**：`DnsErrorKind { InvalidPacket; PointerLoop; TxidMismatch; Truncated; LimitExceeded; Timeout; Network; Tls }`、`DnsError`
- **类型**：`DNS_CLASS_IN`、`DnsLimits`、`RecordType`、`MxData`、`SrvData`、`OptData`、`RecordData`、`DnsQuestion`、`DnsRecord`、`DnsMessage`、`NormalizeDnsName`、`FormatIpv4`、`FormatIpv6`
- **编解码**：`DnsHeader`、`DecodeHeader`、`EncodeName`、`EncodeQuery`、`EncodeQueryWithEdns`、`EncodeQueryInto`、`EncodeMessage`、`EncodeMessageWithLimits`、`EncodeMessageInto`、`EncodeMessageCompressedInto`、`DecodeNameInto`、`DecodeMessage`、`DecodeMessageWithLimits`、`ValidateResponse`、`FrameTcpMessage`、`DecodeTcpLength`
- **客户端与批量 UDP 服务端**（`HAS_NET`）：`DnsClientOptions`、`DnsClient`（`New`、`NewWithOptions`、`NewWithTls`、`WithTlsConfig`、`WithLimits`、`QueryUdp`、`QueryUdpWithTxid`、`QueryUdpBatch`、`QueryTcp`、`QueryTcpWithTxid`、`QueryDot`、`QueryDotWithTxid`、`QueryDoh`、`QueryDohWithTxid`）、`DnsUdpBatchQuery`、`DnsBatchResult`、`DnsUdpServer`

## 测试与验证

全部网络端到端测试均仅绑定本地环回随机端口（`127.0.0.1:0`），零外网依赖，超时均符合 Windows Winsock 粒度要求（`>= 50ms`）：

```sh
lin fetch .
lin fmt --check .
lin check --deny-warnings --include-tests .
lin test --no-cache -v .
lin test --no-cache --opt speed -v .
lin test --no-cache --race -v .
lin bench --opt speed --time 100ms --samples 3 .
```

## 性能基线（`0.1.6` → `0.1.7`）

在 `aarch64-macos` 上使用 [Lin](https://github.com/linlang-dev/lin) `0.22.0` 执行 `lin bench --opt speed --time 100ms --samples 3 --compare pre_opt .` 实测：

| 基准项 | `0.1.6` 基线 | `0.1.7` | 变化 | 吞吐（`0.1.7`） | 分配（`0.1.7`） |
| --- | ---: | ---: | ---: | ---: | ---: |
| `BenchEncodeMessageCompressedInto` | 3.0 us | **1.4 us** | **-52.2%** | **60.0 MB/s** | **0 B / 0** |
| `BenchEncodeQueryInto` | 134.0 ns | **72.7 ns** | **-45.8%** | — | **0 B / 0** |
| `BenchDecodeCompressedName`（8 跳后向指针） | 2.6 us | **2.1 us** | **-20.8%** | **39.2 MB/s** | 694 B / 14 |
| `BenchEncodeQuery` | 377.9 ns | **308.7 ns** | **-18.3%** | — | 92 B / 2 |
| `BenchDecodeHeader` | 15.4 ns | **13.0 ns** | **-15.4%** | **877.4 MB/s** | **0 B / 0** |
| `BenchValidateResponse` | 57.1 ns | **50.1 ns** | **-12.3%** | — | **0 B / 0** |
| `BenchDecodeSrvResponse` | 1.2 us | **1.1 us** | **-10.3%** | — | 335 B / 8 |
| `BenchDecodeNameInto` | 160.1 ns | **144.2 ns** | **-9.9%** | **429.8 MB/s** | **0 B / 0** |
| `BenchDecodeAResponse` | 1.0 us | **934.2 ns** | **-9.5%** | — | 307 B / 7 |

> 所有基准测试均保留完整的 RFC 1035 §4.1.4 严格后向压缩指针环检测与长度/预算校验，并轮转多组确定性样本。共享宿主机的中位数耗时可能随调度负载波动。

## 已知限制（Known Limitations）

- **不支持 DNSSEC 与 mDNS**：不包含 DNSSEC（`RRSIG`/`DNSKEY`/`DS`）签名验证，也不支持 mDNS/LLMNR 组播发现。
- **不包含递归解析器或权威服务端**：仅提供存根客户端、批量 UDP 服务端辅助（`DnsUdpServer`）与 Sans-IO 报文编解码。
- **出站压缩**：`EncodeMessage` / `EncodeMessageInto` 输出未压缩域名以保证简单性与确定性；需要 RFC 1035 §4.1.4 出站后向指针压缩时请使用 `EncodeMessageCompressedInto`（`DnsUdpServer.ServeBatch` 已默认启用）。解码端完整支持 RFC 1035 压缩指针。
- **DoH 传输**：通过 `lin-community/tls` 发送 HTTP/1.1 `POST application/dns-message`；暂不支持 `GET` 参数形式与 HTTP/2、HTTP/3 连接复用。
- **Windows 系统根证书库**：在 Windows 上 `lin-community/tls` 不会自动加载 CryptoAPI 证书库，请通过 `tlsCfg.AddRootCaPem(...)` 显式导入 PEM 证书束。

## 许可证

Apache-2.0 — 详见 [LICENSE](LICENSE)。
