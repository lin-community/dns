# dns

[English](README.md) | 简体中文

纯 Lin 实现的 **RFC 1035** DNS 报文编解码器（Sans-IO）、目标门控（`BuildTarget.HAS_NET`）客户端（支持 **UDP** EDNS0 与 `TC=1` 自动回退 TCP、**TCP**、**DoT** RFC 7858、**DoH** RFC 8484）、权威 **RFC 1035 区域文件与 AXFR（RFC 5936）** 引擎、TTL 有界 **权威/递归缓存**、**DoH/DoT/DoQ（RFC 9250）/mDNS（RFC 6762）** Sans-IO 服务端分发器，以及 **GeoDNS / GSLB** CIDR 最长前缀路由器。基于 [`lin-community/tls`](https://github.com/lin-community/tls)，零 `std.ffi`/`core.ffi`/`@Extern`/`@Link`（`[pure]`）。

## 核心特性

- **纯 Sans-IO RFC 1035 编解码器**（`errors.lin`、`types.lin`、`codec*.lin`）：
  - 零 I/O、零系统时钟、零全局可变状态、零 `unsafe`
  - 支持记录类型：`A`、`AAAA`、`CNAME`、`MX`、`TXT`、`SRV`、`PTR`、`NS`、`OPT`（EDNS0）、强类型 `SOA`/`CAA` RDATA 编解码辅助（`SoaData`、`CaaData`），以及未知类型 `RecordData.Raw` 透传
  - 严格 RFC 1035 §4.1.4 后向压缩指针环检测、分配前硬预算（`DnsLimits`）、标签/域名长度校验、RFC 5952 IPv6 格式化与 2 字节大端 TCP/DoT 分帧
- **权威区域解析与 AXFR 引擎（`0.2.0`）**（`zone_rdata.lin`、`zone_parse.lin`、`zone.lin`、`zone_axfr.lin`）：
  - RFC 1035 主区域文件解析器（`Zone.Parse`），支持 `$ORIGIN`、`$TTL`（秒与 BIND `s`/`m`/`h`/`d`/`w` 后缀）、`;` 注释、多行 `(...)`、所有者继承，以及全部 10 种 RR 类型（`SOA`、`NS`、`A`、`AAAA`、`CNAME`、`MX`、`TXT`、`SRV`、`CAA`、`PTR`）
  - 权威查询解析（`Zone.Lookup`、`Zone.Resolve`）：支持 CNAME 追踪、NODATA/NXDOMAIN 附带 SOA 权威段与域外 `REFUSED`
  - 线程安全原子热重载快照容器（`ZoneStore`，基于 `Mutex`）：`ReloadFromText` 在锁外解析并在出错时 fail-closed 保留旧快照，支持多区域最长后缀匹配
  - RFC 1035 / RFC 5936 SOA 边界 AXFR 分帧（`EncodeAxfrMessages`、`EncodeAxfrTcpStream`、`DecodeAxfrMessages`、`DecodeAxfrTcpStream`），严格拒绝缺失/不匹配的起始或结束 `SOA` 以及尾部脏记录
- **服务端缓存、DoH/DoT/DoQ 分发器与 mDNS（`0.2.0`）**（`server_cache.lin`、`server_doh.lin`、`server.lin`、`server_mdns.lin`）：
  - `DnsCache`（基于 `Mutex`）：TTL 有界正向缓存与 RFC 2308 负向（`NXDOMAIN`/NODATA）缓存、剩余 TTL 倒计时、确定性过期清理与 LRU `maxEntries` 淘汰
  - `DnsHandler` 接口、`AuthoritativeHandler` 与 `CachingHandler`
  - **DoH（RFC 8484）**：HTTP/1.1 `POST application/dns-message` 与 `GET ?dns=<base64url>` 分帧及 `DispatchDoh`
  - **DoT（RFC 7858）**：2 字节长度前缀分帧与分发（`FrameDotMessage`、`DeframeDotMessage`、`DispatchDot`）
  - **DoQ（RFC 9250）**：2 字节长度前缀流分帧与分发（`FrameDoqQuery`、`DeframeDoqQuery`、`DispatchDoq`），严格校验 RFC 9250 §4.2.1 `ID=0` 规则
  - **mDNS（RFC 6762）**：`.local` 组播响应器（`MdnsResponder`）、`QM`/`QU` 标志位、cache-flush 标志位（`MDNS_CACHE_FLUSH_BIT`），并严格拒绝非 `.local` 域名
- **GeoDNS / GSLB 路由器（`0.2.0`）**（`geodns_cidr.lin`、`geodns.lin`）：
  - IPv4 与 IPv6 CIDR 最长前缀子网到区域匹配（`GeoIp`、`GeoCidr`、`GeoSubnetRule`）
  - 加权端点池（`GeoEndpoint`、`GeoPool`）与确定性加权轮询调度
  - 健康状态过滤、无环回退池故障转移、空池或全不健康时 fail-closed，以及线程安全原子健康/权重/策略更新（`GeoDnsRouter`）
- **防欺骗校验与客户端传输层**（`client.lin`、`client_net.lin`、`client_batch.lin`，`@file:When(BuildTarget.HAS_NET)`）：
  - `ValidateResponse` 强制校验 `QR == 1`、`txid` 与回显 `Question`；UDP 额外校验来源地址
  - 支持 `QueryUdp`（含 `TC=1` 自动回退 TCP）、`QueryUdpBatch`、`QueryTcp`、`QueryDot`、`QueryDoh` 与批量 UDP 服务端 `DnsUdpServer`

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

### 权威区域、热重载、缓存与 DoH/DoT/DoQ 分发（`0.2.0`）

```lin
import dns

let zoneText = """
$ORIGIN example.com.
$TTL 300
@ IN SOA ns1.example.com. ops.example.com. 2026010101 3600 900 604800 60
@ IN NS ns1.example.com.
api IN A 192.0.2.10
"""
let store = dns.ZoneStore.New(try dns.Zone.Parse(zoneText, ""))
let handler = dns.AuthoritativeHandler.New(store)
let limits = dns.DnsLimits.Default()

// 分发 RFC 8484 DoH POST、RFC 7858 DoT 或 RFC 9250 DoQ（txid=0）
let qWire = try dns.EncodeQuery(0x1234u16, "api.example.com", .A)
let dohReq = try dns.EncodeDohHttpRequest("dns.example.com", "/dns-query", qWire.AsSlice())
let dohResp = try dns.DispatchDoh(handler, dohReq.AsSlice(), limits)
let dotResp = try dns.DispatchDot(handler, (try dns.FrameDotMessage(qWire.AsSlice())).AsSlice(), limits)
```

### GeoDNS / GSLB 路由（`0.2.0`）

```lin
import dns

let router = try dns.GeoDnsRouter.New(dns.GeoPolicy{
	rules: [
		try dns.GeoSubnetRule.FromCidr("0.0.0.0/0", "global"),
		try dns.GeoSubnetRule.FromCidr("10.20.0.0/16", "us-east"),
	]
	pools: [
		dns.GeoPool{
			name: "us-east"
			endpoints: [dns.GeoEndpoint{ id: "e1"; target: "198.51.100.1"; weight: 3; healthy: true; ttl: 30u32 }]
			fallbackPool: .Some("global")
		},
		dns.GeoPool{
			name: "global"
			endpoints: [dns.GeoEndpoint{ id: "g1"; target: "203.0.113.10"; weight: 1; healthy: true; ttl: 60u32 }]
			fallbackPool: .None
		},
	]
	defaultPool: .Some("global")
})
let decision = try router.Route("10.20.5.5")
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
let udpResp = try client.QueryUdp("127.0.0.1:5353", "example.com", .A)

var tlsCfg = tls.TlsClientConfig.Default()
try tlsCfg.AddRootCaPem(caPem)
let dotClient = client.WithTlsConfig(tlsCfg)
let dotResp = try dotClient.QueryDot("dns.example.com:853", "example.com", .AAAA)
let dohResp = try dotClient.QueryDoh("https://dns.example.com/dns-query", "example.com", .SRV)
```

## 导出契约

- **错误与核心类型**：`DnsErrorKind`、`DnsError`、`DNS_CLASS_IN`、`DNS_TYPE_SOA`、`DNS_TYPE_AXFR`、`DNS_TYPE_ANY`、`DNS_TYPE_CAA`、`DNS_RCODE_*`、`DnsLimits`、`RecordType`、`MxData`、`SrvData`、`OptData`、`SoaData`、`CaaData`、`RecordData`、`DnsQuestion`、`DnsRecord`、`DnsMessage`、`NormalizeDnsName`、`FormatIpv4`、`FormatIpv6`、`ParseIpv4`、`ParseIpv6`、`ParseZoneTtl`
- **编解码**：`DnsHeader`、`DecodeHeader`、`EncodeName`、`EncodeQuery`、`EncodeQueryWithEdns`、`EncodeQueryInto`、`EncodeMessage`、`EncodeMessageWithLimits`、`EncodeMessageInto`、`EncodeMessageCompressedInto`、`DecodeNameInto`、`DecodeMessage`、`DecodeMessageWithLimits`、`ValidateResponse`、`FrameTcpMessage`、`DecodeTcpLength`
- **区域与 AXFR（`0.2.0`）**：`Zone`、`ZoneStore`、`EncodeAxfrMessages`、`EncodeAxfrTcpStream`、`DecodeAxfrMessages`、`DecodeAxfrTcpStream`
- **服务端缓存、DoH/DoT/DoQ 与 mDNS（`0.2.0`）**：`DnsCacheConfig`、`DnsCacheStats`、`DnsCacheHit`、`DnsCache`、`DnsHandler`、`AuthoritativeHandler`、`CachingHandler`、`DOH_CONTENT_TYPE`、`DohRequest`、`DohResponse`、`EncodeBase64UrlNoPad`、`DecodeBase64UrlNoPad`、`EncodeDohHttpRequest`、`EncodeDohGetHttpRequest`、`DecodeDohHttpRequest`、`EncodeDohHttpResponse`、`DecodeDohHttpResponse`、`DispatchDoh`、`FrameDotMessage`、`DeframeDotMessage`、`DispatchDot`、`FrameDoqQuery`、`DeframeDoqQuery`、`DispatchDoq`、`MDNS_PORT`、`MDNS_IPV4_GROUP`、`MDNS_IPV6_GROUP`、`MDNS_QU_BIT`、`MDNS_CACHE_FLUSH_BIT`、`IsMdnsLocalName`、`IsMdnsUnicastQuestion`、`MdnsQuestionClass`、`HasMdnsCacheFlush`、`MdnsRecordClass`、`MakeMdnsQuestion`、`MdnsReply`、`MdnsResponder`
- **GeoDNS / GSLB（`0.2.0`）**：`GeoIp`、`GeoCidr`、`GeoSubnetRule`、`GeoEndpoint`、`GeoPool`、`GeoPolicy`、`GeoDecision`、`GeoDnsRouter`
- **客户端与批量 UDP 服务端**（`HAS_NET`）：`DnsClientOptions`、`DnsClient`、`DnsUdpBatchQuery`、`DnsBatchResult`、`DnsUdpServer`

## 测试与验证

全部测试仅绑定本地环回随机端口（`127.0.0.1:0`），零外网依赖：

```sh
lin fetch .
lin fmt --check .
lin check --deny-warnings --include-tests .
lin test --no-cache -v .
lin test --no-cache --opt speed -v .
lin test --no-cache --race -v .
lin bench --opt speed --time 100ms --samples 3 .
```

## 性能基准（`0.2.0`，Lin `0.22.0 --opt speed`）

在 `aarch64-macos` 上使用 [Lin](https://github.com/linlang-dev/lin) `0.22.0` 执行 `lin bench --opt speed --time 100ms --samples 3 .` 实测：

| 基准项 | 中位数耗时 | 吞吐 | 分配 |
| --- | ---: | ---: | ---: |
| `BenchDecodeHeader` | **17.0 ns** | **673.8 MB/s** | **0 B / 0** |
| `BenchValidateResponse` | **48.4 ns** | — | **0 B / 0** |
| `BenchEncodeQueryInto` | **76.4 ns** | — | **0 B / 0** |
| `BenchDecodeNameInto` | **157.1 ns** | **394.6 MB/s** | **0 B / 0** |
| `BenchEncodeQuery` | **321.4 ns** | — | 92 B / 2 |
| `BenchZoneLookup`（`0.2.0`） | **392.1 ns** | — | 247 B / 2 |
| `BenchGeoDnsRoute`（`0.2.0`） | **642.8 ns** | — | 112 B / 2 |
| `BenchDecodeAResponse` | **1.0 us** | — | 307 B / 7 |
| `BenchCacheLookup`（`0.2.0`） | **1.1 us** | — | 323 B / 9 |
| `BenchDecodeSrvResponse` | **1.2 us** | — | 333 B / 8 |
| `BenchEncodeMessageCompressedInto` | **1.5 us** | **57.6 MB/s** | **0 B / 0** |
| `BenchDecodeCompressedName`（8 跳） | **2.2 us** | **36.7 MB/s** | 692 B / 14 |
| `BenchDoqDispatch`（`0.2.0`） | **3.0 us** | **11.7 MB/s** | 1.0 KB / 16 |
| `BenchDotDispatch`（`0.2.0`） | **3.2 us** | **10.9 MB/s** | 1.0 KB / 16 |
| `BenchDohDispatch`（`0.2.0`） | **8.8 us** | **19.5 MB/s** | 3.0 KB / 56 |

> 共享宿主机的中位数耗时随调度负载波动；0.1.7 核心编解码热路径未做破坏性改动，内存分配（`B/op` / `allocs/op`）保持完全一致。

## 已知限制（Known Limitations）

- **不支持 DNSSEC**：未实现 DNSSEC（`RRSIG`/`DNSKEY`/`DS`/`NSEC3`）签名与验证链。
- **Sans-IO DoQ 与 mDNS 传输层**：DoQ（RFC 9250）与 mDNS（RFC 6762）提供完整的 Sans-IO 分帧、`ID=0` / `.local` 校验与响应器状态机；实际 QUIC/组播套接字事件循环由应用传输层驱动。
- **DoH 客户端**：`DnsClient.QueryDoh` 通过 `lin-community/tls` 发送 HTTP/1.1 `POST application/dns-message`；服务端 `DecodeDohHttpRequest` / `DispatchDoh` 同时支持 `POST` 与 `GET ?dns=`。
- **Windows 系统根证书库**：在 Windows 上 `lin-community/tls` 不会自动加载 CryptoAPI 证书库，请通过 `tlsCfg.AddRootCaPem(...)` 显式导入 PEM 证书束。

## 许可证

Apache-2.0 — 详见 [LICENSE](LICENSE)。
