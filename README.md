# dns

English | [简体中文](README.zh-CN.md)

Pure-Lin **RFC 1035** DNS wire codec (Sans-IO) and target-gated (`BuildTarget.HAS_NET`) client supporting **UDP** (4096 B receive buffer, optional EDNS0 `OPT` RR, automatic `TC=1` → TCP fallback), **DNS-over-TCP** (RFC 1035 §4.2.2), **DNS-over-TLS** (RFC 7858), and **DNS-over-HTTPS** (RFC 8484 POST `application/dns-message`). Built on top of [`lin-community/tls`](https://github.com/lin-community/tls) with zero `std.ffi`/`core.ffi`/`@Extern`/`@Link` (`[pure]`).

## Features

- **Pure Sans-IO RFC 1035 Codec** (`errors.lin`, `types.lin`, `codec.lin`, `codec_query.lin`, `codec_compress.lin`, `codec_name.lin`, `codec_decode.lin`):
  - Zero I/O, zero system clock, zero global mutable state, zero `unsafe`
  - Resource records: `A`, `AAAA`, `CNAME`, `MX`, `TXT` (multi-segment character-strings), `SRV`, `PTR`, `NS`, `OPT` (EDNS0), plus opaque `RecordData.Raw` preservation for unknown types
  - Strict compression pointer loop detection (self-referential, mutual, and multi-hop cycles) with stack-tracked visited offsets and configurable `maxPointerJumps` (default `16`)
  - Pre-allocation hard budgets (`DnsLimits`): `maxPacketBytes` (default `65535`), `maxPointerJumps` (default `16`), `maxRecords` (default `1024`) enforced before `List.WithCapacity`
  - Label (`<= 63 B`) and domain wire length (`<= 255 B`) validation on both encode and decode; rejects reserved label type bits (`01`/`10`), control/null bytes, empty interior labels, and pointers into the 12-byte header
  - RFC 5952 IPv6 formatting (`FormatIpv6`) and dotted-quad IPv4 formatting (`FormatIpv4`)
  - RFC 1035 §4.2.2 2-byte big-endian TCP/DoT framing helpers (`FrameTcpMessage`, `DecodeTcpLength`)
- **Anti-Spoofing Validation**:
  - `ValidateResponse` / `DnsMessage.ValidateResponseFor` enforces **`QR == 1`**, exact **`txid` match**, and exact single echoed **`Question` match** (ASCII case-insensitive with trailing-dot normalization)
  - UDP client also verifies responder source IP and port match the queried server
- **Client Transports** (`client.lin`, `client_net.lin`, `client_batch.lin`, `@file:When(BuildTarget.HAS_NET)`):
  - `QueryUdp`: CSPRNG `txid`, 4096 B default receive buffer, optional EDNS0 `OPT` RR, retry on timeout, automatic `TC=1` → TCP fallback
  - `QueryTcp`: RFC 1035 §4.2.2 2-byte length-prefixed query/response over TCP
  - `QueryDot`: RFC 7858 DNS-over-TLS (default port `853`) with strict TLS 1.3 certificate and hostname verification by default
  - `QueryDoh`: RFC 8484 `POST` with `Content-Type: application/dns-message` and `Accept: application/dns-message`; rejects plaintext `http://` and verifies HTTP `200`, `Content-Type`, and TLS certificate/hostname by default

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

### UDP, DoT, and DoH Client

```lin
import dns
import tls

let client = dns.DnsClient.NewWithOptions(dns.DnsClientOptions{
	timeoutMs: 5000
	maxRetries: 1
	ednsUdpSize: 4096
})

// UDP (automatically falls back to TCP if TC=1)
let udpResp = try client.QueryUdp("127.0.0.1:5353", "example.com", .A)

// DoT (RFC 7858) with strict certificate/hostname verification (default)
var tlsCfg = tls.TlsClientConfig.Default()
try tlsCfg.AddRootCaPem(caPem) // optional custom root CA PEM bundle
let dotClient = client.WithTlsConfig(tlsCfg)
let dotResp = try dotClient.QueryDot("dns.example.com:853", "example.com", .AAAA)

// DoH (RFC 8484 POST application/dns-message)
let dohResp = try dotClient.QueryDoh("https://dns.example.com/dns-query", "example.com", .SRV)
```

For IP-literal DoT/DoH endpoints with a custom CA certificate, set `tlsCfg.serverName` when overriding the SNI/verification name.

## Exported Contract

- **Errors**: `DnsErrorKind { InvalidPacket; PointerLoop; TxidMismatch; Truncated; LimitExceeded; Timeout; Network; Tls }`, `DnsError`
- **Types**: `DNS_CLASS_IN`, `DnsLimits`, `RecordType`, `MxData`, `SrvData`, `OptData`, `RecordData`, `DnsQuestion`, `DnsRecord`, `DnsMessage`, `NormalizeDnsName`, `FormatIpv4`, `FormatIpv6`
- **Codec**: `DnsHeader`, `DecodeHeader`, `EncodeName`, `EncodeQuery`, `EncodeQueryWithEdns`, `EncodeQueryInto`, `EncodeMessage`, `EncodeMessageWithLimits`, `EncodeMessageInto`, `EncodeMessageCompressedInto`, `DecodeNameInto`, `DecodeMessage`, `DecodeMessageWithLimits`, `ValidateResponse`, `FrameTcpMessage`, `DecodeTcpLength`
- **Client & Batch UDP Server** (`HAS_NET`): `DnsClientOptions`, `DnsClient` (`New`, `NewWithOptions`, `NewWithTls`, `WithTlsConfig`, `WithLimits`, `QueryUdp`, `QueryUdpWithTxid`, `QueryUdpBatch`, `QueryTcp`, `QueryTcpWithTxid`, `QueryDot`, `QueryDotWithTxid`, `QueryDoh`, `QueryDohWithTxid`), `DnsUdpBatchQuery`, `DnsBatchResult`, `DnsUdpServer`

## Testing & Verification

All network E2E tests bind ephemeral loopback ports (`127.0.0.1:0`) with zero external internet dependency and Windows Winsock-safe timeouts (`>= 50ms`):

```sh
lin fetch .
lin fmt --check .
lin check --deny-warnings --include-tests .
lin test --no-cache -v .
lin test --no-cache --opt speed -v .
lin test --no-cache --race -v .
lin bench --opt speed --time 100ms --samples 3 .
```

## Performance Baselines (`0.1.6` → `0.1.7`)

Measured with [Lin](https://github.com/linlang-dev/lin) `0.22.0` on `aarch64-macos` via `lin bench --opt speed --time 100ms --samples 3 --compare pre_opt .`:

| Benchmark | `0.1.6` Baseline | `0.1.7` | Delta | Throughput (`0.1.7`) | Allocs (`0.1.7`) |
| --- | ---: | ---: | ---: | ---: | ---: |
| `BenchEncodeMessageCompressedInto` | 3.0 us | **1.4 us** | **-52.2%** | **60.0 MB/s** | **0 B / 0** |
| `BenchEncodeQueryInto` | 134.0 ns | **72.7 ns** | **-45.8%** | — | **0 B / 0** |
| `BenchDecodeCompressedName` (8-hop backward) | 2.6 us | **2.1 us** | **-20.8%** | **39.2 MB/s** | 694 B / 14 |
| `BenchEncodeQuery` | 377.9 ns | **308.7 ns** | **-18.3%** | — | 92 B / 2 |
| `BenchDecodeHeader` | 15.4 ns | **13.0 ns** | **-15.4%** | **877.4 MB/s** | **0 B / 0** |
| `BenchValidateResponse` | 57.1 ns | **50.1 ns** | **-12.3%** | — | **0 B / 0** |
| `BenchDecodeSrvResponse` | 1.2 us | **1.1 us** | **-10.3%** | — | 335 B / 8 |
| `BenchDecodeNameInto` | 160.1 ns | **144.2 ns** | **-9.9%** | **429.8 MB/s** | **0 B / 0** |
| `BenchDecodeAResponse` | 1.0 us | **934.2 ns** | **-9.5%** | — | 307 B / 7 |

> All benchmarks keep strict RFC 1035 §4.1.4 backward-only compression pointer loop detection and length/budget checks enabled and rotate across deterministic samples. Shared-host latency medians vary with scheduler load.

## Known Limitations

- **No DNSSEC or mDNS**: Does not verify DNSSEC (`RRSIG`/`DNSKEY`/`DS`) signatures or perform mDNS/LLMNR multicast discovery.
- **No recursive resolver / authoritative server**: Provides a stub client, batch UDP server helper (`DnsUdpServer`), and Sans-IO wire codec only.
- **Outbound compression**: `EncodeMessage` / `EncodeMessageInto` emit uncompressed domain names for simplicity and determinism; use `EncodeMessageCompressedInto` for RFC 1035 §4.1.4 outbound backward-pointer compression (also used by `DnsUdpServer.ServeBatch`). Decoding fully supports RFC 1035 compression pointers.
- **DoH transport**: Uses HTTP/1.1 `POST application/dns-message` via `lin-community/tls`; `GET` wire-format queries and HTTP/2/HTTP/3 pooling are not yet implemented.
- **Windows system root store**: On Windows, `lin-community/tls` does not auto-load CryptoAPI certificate stores; supply a PEM bundle via `tlsCfg.AddRootCaPem(...)`.

## License

Apache-2.0 — see [LICENSE](LICENSE).
