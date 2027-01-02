# dns

English | [简体中文](README.zh-CN.md)

Pure-Lin **RFC 1035** DNS wire codec (Sans-IO), target-gated (`BuildTarget.HAS_NET`) client (**UDP** with EDNS0 + `TC=1` TCP fallback, **TCP**, **DoT** RFC 7858, **DoH** RFC 8484), authoritative **RFC 1035 zone master-file & AXFR** engine (RFC 5936), TTL-bounded **authoritative/recursive cache**, **DoH/DoT/DoQ (RFC 9250)/mDNS (RFC 6762)** Sans-IO server dispatchers, and **GeoDNS / GSLB** CIDR longest-prefix router. Built on top of [`lin-community/tls`](https://github.com/lin-community/tls) with zero `std.ffi`/`core.ffi`/`@Extern`/`@Link` (`[pure]`).

## Features

- **Pure Sans-IO RFC 1035 Codec** (`errors.lin`, `types.lin`, `codec*.lin`):
  - Zero I/O, zero system clock, zero global mutable state, zero `unsafe`
  - Resource records: `A`, `AAAA`, `CNAME`, `MX`, `TXT` (multi-segment character-strings), `SRV`, `PTR`, `NS`, `OPT` (EDNS0), typed `SOA`/`CAA` RDATA helpers (`SoaData`, `CaaData`), plus opaque `RecordData.Raw` preservation
  - Strict RFC 1035 §4.1.4 backward-only compression pointer loop detection, pre-allocation budgets (`DnsLimits`), label/domain length validation, RFC 5952 IPv6 formatting (`FormatIpv6`), and 2-byte big-endian TCP/DoT framing (`FrameTcpMessage`, `DecodeTcpLength`)
- **Authoritative Zone & AXFR Engine (`0.2.0`)** (`zone_rdata.lin`, `zone_parse.lin`, `zone.lin`, `zone_axfr.lin`):
  - RFC 1035 master-file parser (`Zone.Parse`) supporting `$ORIGIN`, `$TTL` (seconds and BIND `s`/`m`/`h`/`d`/`w` suffixes), comments, multi-line `(...)`, owner inheritance, and all 10 RR types (`SOA`, `NS`, `A`, `AAAA`, `CNAME`, `MX`, `TXT`, `SRV`, `CAA`, `PTR`)
  - Authoritative resolution (`Zone.Lookup`, `Zone.Resolve`) with CNAME chasing, NODATA/NXDOMAIN + SOA authority, and out-of-zone `REFUSED`
  - Thread-safe atomic hot-reload snapshot container (`ZoneStore`, backed by `Mutex`) with fail-closed `ReloadFromText` and multi-zone longest-suffix matching
  - RFC 1035 / RFC 5936 SOA-bounded AXFR framing (`EncodeAxfrMessages`, `EncodeAxfrTcpStream`, `DecodeAxfrMessages`, `DecodeAxfrTcpStream`) rejecting missing/mismatched opening or closing `SOA` records and trailing records
- **Server Cache, DoH/DoT/DoQ Dispatchers & mDNS (`0.2.0`)** (`server_cache.lin`, `server_doh.lin`, `server.lin`, `server_mdns.lin`):
  - `DnsCache` (`Mutex`-backed): TTL-bounded positive & RFC 2308 negative (`NXDOMAIN`/NODATA) caching with remaining-TTL countdown, deterministic expiry, and LRU `maxEntries` eviction
  - `DnsHandler` trait, `AuthoritativeHandler`, and `CachingHandler`
  - **DoH (RFC 8484)**: HTTP/1.1 `POST application/dns-message` and `GET ?dns=<base64url>` framing & `DispatchDoh`
  - **DoT (RFC 7858)**: 2-byte length-prefixed framing (`FrameDotMessage`, `DeframeDotMessage`, `DispatchDot`)
  - **DoQ (RFC 9250)**: 2-byte length-prefixed stream framing (`FrameDoqQuery`, `DeframeDoqQuery`, `DispatchDoq`) strictly enforcing the RFC 9250 §4.2.1 `ID=0` rule
  - **mDNS (RFC 6762)**: `.local` responder (`MdnsResponder`), `QM`/`QU` question bits, cache-flush bit (`MDNS_CACHE_FLUSH_BIT`), and strict rejection of non-`.local` names
- **GeoDNS / GSLB Router (`0.2.0`)** (`geodns_cidr.lin`, `geodns.lin`):
  - IPv4 & IPv6 CIDR longest-prefix subnet-to-region matching (`GeoIp`, `GeoCidr`, `GeoSubnetRule`)
  - Weighted endpoint pools (`GeoEndpoint`, `GeoPool`) with deterministic weighted round-robin selection
  - Health-state filtering, cycle-safe fallback pool failover, fail-closed behavior on empty/all-unhealthy pools, and thread-safe atomic health/weight/policy updates (`GeoDnsRouter`)
- **Anti-Spoofing Validation & Client Transports** (`client.lin`, `client_net.lin`, `client_batch.lin`, `@file:When(BuildTarget.HAS_NET)`):
  - `ValidateResponse` enforces `QR == 1`, exact `txid`, and echoed `Question` match; UDP verifies responder source address
  - `QueryUdp` (with automatic `TC=1` → TCP fallback), `QueryUdpBatch`, `QueryTcp`, `QueryDot`, `QueryDoh`, and high-throughput batch `DnsUdpServer`

## Quick Start

### Sans-IO Encode & Decode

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

### Authoritative Zone, Hot-Reload, Cache, and DoH/DoT/DoQ Dispatch (`0.2.0`)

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

// Dispatch RFC 8484 DoH POST, RFC 7858 DoT, or RFC 9250 DoQ (txid=0)
let qWire = try dns.EncodeQuery(0x1234u16, "api.example.com", .A)
let dohReq = try dns.EncodeDohHttpRequest("dns.example.com", "/dns-query", qWire.AsSlice())
let dohResp = try dns.DispatchDoh(handler, dohReq.AsSlice(), limits)
let dotResp = try dns.DispatchDot(handler, (try dns.FrameDotMessage(qWire.AsSlice())).AsSlice(), limits)
```

### GeoDNS / GSLB Routing (`0.2.0`)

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

### UDP, DoT, and DoH Client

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

## Exported Contract

- **Errors & Core Types**: `DnsErrorKind`, `DnsError`, `DNS_CLASS_IN`, `DNS_TYPE_SOA`, `DNS_TYPE_AXFR`, `DNS_TYPE_ANY`, `DNS_TYPE_CAA`, `DNS_RCODE_*`, `DnsLimits`, `RecordType`, `MxData`, `SrvData`, `OptData`, `SoaData`, `CaaData`, `RecordData`, `DnsQuestion`, `DnsRecord`, `DnsMessage`, `NormalizeDnsName`, `FormatIpv4`, `FormatIpv6`, `ParseIpv4`, `ParseIpv6`, `ParseZoneTtl`
- **Codec**: `DnsHeader`, `DecodeHeader`, `EncodeName`, `EncodeQuery`, `EncodeQueryWithEdns`, `EncodeQueryInto`, `EncodeMessage`, `EncodeMessageWithLimits`, `EncodeMessageInto`, `EncodeMessageCompressedInto`, `DecodeNameInto`, `DecodeMessage`, `DecodeMessageWithLimits`, `ValidateResponse`, `FrameTcpMessage`, `DecodeTcpLength`
- **Zone & AXFR (`0.2.0`)**: `Zone`, `ZoneStore`, `EncodeAxfrMessages`, `EncodeAxfrTcpStream`, `DecodeAxfrMessages`, `DecodeAxfrTcpStream`
- **Server Cache, DoH/DoT/DoQ & mDNS (`0.2.0`)**: `DnsCacheConfig`, `DnsCacheStats`, `DnsCacheHit`, `DnsCache`, `DnsHandler`, `AuthoritativeHandler`, `CachingHandler`, `DOH_CONTENT_TYPE`, `DohRequest`, `DohResponse`, `EncodeBase64UrlNoPad`, `DecodeBase64UrlNoPad`, `EncodeDohHttpRequest`, `EncodeDohGetHttpRequest`, `DecodeDohHttpRequest`, `EncodeDohHttpResponse`, `DecodeDohHttpResponse`, `DispatchDoh`, `FrameDotMessage`, `DeframeDotMessage`, `DispatchDot`, `FrameDoqQuery`, `DeframeDoqQuery`, `DispatchDoq`, `MDNS_PORT`, `MDNS_IPV4_GROUP`, `MDNS_IPV6_GROUP`, `MDNS_QU_BIT`, `MDNS_CACHE_FLUSH_BIT`, `IsMdnsLocalName`, `IsMdnsUnicastQuestion`, `MdnsQuestionClass`, `HasMdnsCacheFlush`, `MdnsRecordClass`, `MakeMdnsQuestion`, `MdnsReply`, `MdnsResponder`
- **GeoDNS / GSLB (`0.2.0`)**: `GeoIp`, `GeoCidr`, `GeoSubnetRule`, `GeoEndpoint`, `GeoPool`, `GeoPolicy`, `GeoDecision`, `GeoDnsRouter`
- **Client & Batch UDP Server** (`HAS_NET`): `DnsClientOptions`, `DnsClient`, `DnsUdpBatchQuery`, `DnsBatchResult`, `DnsUdpServer`

## Testing & Verification

All tests are self-contained with ephemeral loopback sockets (`127.0.0.1:0`) and zero external internet dependency:

```sh
lin fetch .
lin fmt --check .
lin check --deny-warnings --include-tests .
lin test --no-cache -v .
lin test --no-cache --opt speed -v .
lin test --no-cache --race -v .
lin bench --opt speed --time 100ms --samples 3 .
```

## Benchmarks (`0.2.0`, Lin `0.22.0 --opt speed`)

Measured with [Lin](https://github.com/linlang-dev/lin) `0.22.0` on `aarch64-macos` via `lin bench --opt speed --time 100ms --samples 3 .`:

| Benchmark | Median | Throughput | Allocs |
| --- | ---: | ---: | ---: |
| `BenchDecodeHeader` | **17.0 ns** | **673.8 MB/s** | **0 B / 0** |
| `BenchValidateResponse` | **48.4 ns** | — | **0 B / 0** |
| `BenchEncodeQueryInto` | **76.4 ns** | — | **0 B / 0** |
| `BenchDecodeNameInto` | **157.1 ns** | **394.6 MB/s** | **0 B / 0** |
| `BenchEncodeQuery` | **321.4 ns** | — | 92 B / 2 |
| `BenchZoneLookup` (`0.2.0`) | **392.1 ns** | — | 247 B / 2 |
| `BenchGeoDnsRoute` (`0.2.0`) | **642.8 ns** | — | 112 B / 2 |
| `BenchDecodeAResponse` | **1.0 us** | — | 307 B / 7 |
| `BenchCacheLookup` (`0.2.0`) | **1.1 us** | — | 323 B / 9 |
| `BenchDecodeSrvResponse` | **1.2 us** | — | 333 B / 8 |
| `BenchEncodeMessageCompressedInto` | **1.5 us** | **57.6 MB/s** | **0 B / 0** |
| `BenchDecodeCompressedName` (8-hop) | **2.2 us** | **36.7 MB/s** | 692 B / 14 |
| `BenchDoqDispatch` (`0.2.0`) | **3.0 us** | **11.7 MB/s** | 1.0 KB / 16 |
| `BenchDotDispatch` (`0.2.0`) | **3.2 us** | **10.9 MB/s** | 1.0 KB / 16 |
| `BenchDohDispatch` (`0.2.0`) | **8.8 us** | **19.5 MB/s** | 3.0 KB / 56 |

> Shared-host latency medians vary with scheduler load; core 0.1.7 codec hot paths are unchanged with identical `B/op` and `allocs/op`.

## Known Limitations

- **No DNSSEC**: Does not sign or validate DNSSEC (`RRSIG`/`DNSKEY`/`DS`/`NSEC3`) chains.
- **Sans-IO DoQ & mDNS transports**: DoQ (RFC 9250) and mDNS (RFC 6762) provide complete Sans-IO framing, ID=0 / `.local` validation, and responder state machines; live QUIC/multicast socket I/O loops are left to the application transport layer.
- **DoH client**: `DnsClient.QueryDoh` uses HTTP/1.1 `POST application/dns-message` via `lin-community/tls`; server-side `DecodeDohHttpRequest` / `DispatchDoh` supports both `POST` and `GET ?dns=`.
- **Windows system root store**: On Windows, `lin-community/tls` does not auto-load CryptoAPI certificate stores; supply a PEM bundle via `tlsCfg.AddRootCaPem(...)`.

## License

Apache-2.0 — see [LICENSE](LICENSE).
