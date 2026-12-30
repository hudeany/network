# Network utilities for Java

[![Maven Central](https://img.shields.io/maven-central/v/de.soderer/network)](https://central.sonatype.com/artifact/de.soderer/network)

A lightweight Java library for **HTTP requests**, **TLS certificate checks** and common **network tasks**, without any external dependencies.

## Features

- **HTTP client**: all methods, URL and form parameters, JSON or other bodies, cookies, headers, basic authentication
- **HTTP/1.1 and HTTP/2**: selectable per request, with automatic fallback to HTTP/1.1; the response tells which version was actually used
- **File upload and download**: multipart uploads, downloads to a stream, a file or a directory (file name taken from the response)
- **Redirects**: optional, with hop limit; credentials are never forwarded to other origins
- **Timeouts** for connecting and for reading, set separately
- **Proxy support** including proxy authentication
- **Flexible TLS checks**: system truststore, own truststore (PKCS12 or JKS) or PEM certificate, trust on first use, or no check for test stages
- **HTTP request parser** for simple servers, hardened against oversized and smuggled requests
- **DNS client**: queries all common record types (A, MX, TXT, CAA, HTTPS, ...) with TTL, or collects all DNS information about a URL
- **DKIM key check**: looks up public DKIM keys in DNS and checks whether a private key belongs to them
- **TLS information**: shows the negotiated connection, the certificates with their problems and the TLS versions accepted by a server
- **Network tools**: connection test (also through a proxy), ping, Wake-on-LAN, validation of IP addresses, host names and email addresses

## Contents

- [Installation](#installation)
- [HTTP requests](#http-requests)
  - [GET with parameters](#get-with-parameters)
  - [POST form data](#post-form-data)
  - [JSON or other request bodies](#json-or-other-request-bodies)
  - [File upload](#file-upload)
  - [File download](#file-download)
  - [Proxy](#proxy)
  - [HTTP/2](#http2)
- [TLS certificate checks](#tls-certificate-checks)
- [TLS information](#tls-information)
- [Parse HTTP requests on server side](#parse-http-requests-on-server-side)
- [DNS queries](#dns-queries)
- [DKIM keys](#dkim-keys)
- [Network tools](#network-tools)

## Installation

The library is available on Maven Central. Replace `VERSION` with the version shown in the badge above.

**Maven**

```xml
<dependency>
	<groupId>de.soderer</groupId>
	<artifactId>network</artifactId>
	<version>VERSION</version>
</dependency>
```

**Gradle**

```groovy
implementation "de.soderer:network:VERSION"
```

**Without a build tool**, download the jar from the [GitHub releases](https://github.com/hudeany/network/releases).

## HTTP requests

All classes are in the package `de.soderer.network`. Requests are built with chained setters and executed by `HttpUtilities.executeHttpRequest`. The response is returned for every HTTP status code, so check `getHttpCode()`.

### GET with parameters

```java
final HttpRequest request = new HttpRequest(HttpMethod.GET, "https://example.com/api/users")
	.addUrlParameter("page", 2)
	.addHeader("Accept", "application/json")
	.setConnectionTimeoutMillis(5000)
	.setReadTimeoutMillis(30000)
	.setFollowRedirects(true);

final HttpResponse response = HttpUtilities.executeHttpRequest(request);

if (response.getHttpCode() == 200) {
	System.out.println(response.getContent());
} else {
	System.out.println("Error: " + response.getHttpCode() + " " + response.getHttpCodeMessage());
}
```

A URL without protocol gets `https://`. Use `setMaxRedirects(int)` for a custom hop limit.

### POST form data

`new HttpRequest(url)` creates a POST request. Post parameters are sent URL encoded.

```java
final HttpRequest request = new HttpRequest("https://example.com/login")
	.addPostParameter("user", "alice")
	.addPostParameter("password", "secret");
```

### JSON or other request bodies

```java
final HttpRequest request = new HttpRequest(HttpMethod.PUT, "https://example.com/api/users/42")
	.addHeader(HttpConstants.HTTPHEADERNAME_CONTENTTYPE, HttpContentType.Json.getStringRepresentation())
	.addBasicAuthenticationHeader("alice", "secret")
	.setRequestBody("{\"name\": \"Alice\"}");
```

Large bodies can be streamed with `setRequestBodyContentStream(inputStream)`.

### File upload

Files are sent as `multipart/form-data`, together with any post parameters.

```java
final HttpRequest request = new HttpRequest("https://example.com/upload")
	.addPostParameter("description", "Monthly report")
	.addUploadFileData("file", "report.pdf", Files.readAllBytes(Path.of("report.pdf")));
```

### File download

There are three ways to receive the response body instead of `getContent()`:

| Method | Behavior |
|---|---|
| `setDownloadStream(outputStream)` | Writes every response body into the stream |
| `setDownloadFile(file)` | Writes every response body into the file |
| `setDownloadTarget(directoryOrFile)` | Saves only real file downloads (`Content-Disposition: attachment`), other responses stay in `getContent()` |

With a download target directory, the file name is taken from the response. Existing files are never overwritten; like a browser, the library uses `report (1).pdf` instead.

```java
final HttpRequest request = new HttpRequest(HttpMethod.GET, "https://example.com/report.pdf")
	.setDownloadTarget(new File("downloads"));

final HttpResponse response = HttpUtilities.executeHttpRequest(request);
System.out.println(response.getDownloadedFilePath());
```

### Proxy

```java
// Explicit proxy
final Proxy proxy = new Proxy(Proxy.Type.HTTP, new InetSocketAddress("proxy.example.com", 3128));
// ... or from a text like "proxy.example.com:3128", "http://[::1]:3128/" or "DIRECT"
final Proxy proxyFromConfig = HttpUtilities.getProxyFromString("proxy.example.com:3128");

HttpUtilities.executeHttpRequest(request, proxy);

// Proxy with authentication
HttpUtilities.executeHttpRequest(request, proxy, "proxyUser", "proxyPassword", null, false);
```

Without a proxy parameter, the JVM's default proxy settings are used. Pass `Proxy.NO_PROXY` for a direct connection.

### HTTP/2

Requests use HTTP/1.1 by default. HTTP/2 is requested per request with `setHttpVersion`. If the server does not support HTTP/2, the request falls back to HTTP/1.1 automatically. `getHttpVersion()` of the response tells which version was actually used.

```java
final HttpRequest request = new HttpRequest(HttpMethod.GET, "https://example.com/api/users")
	.setHttpVersion(HttpVersion.HTTP_2);

final HttpResponse response = HttpUtilities.executeHttpRequest(request);

System.out.println(response.getHttpVersion()); // HTTP_2, or HTTP_1_1 after a fallback
```

| Requested | Server | `response.getHttpVersion()` |
|---|---|---|
| `HTTP_1_1` (default) | any | `HTTP_1_1`, or `HTTP_1_0` for a very old server |
| `HTTP_2` | supports HTTP/2 | `HTTP_2` |
| `HTTP_2` | only HTTP/1.1 | `HTTP_1_1` |

For `https://` the version is negotiated during the TLS handshake (ALPN), for `http://` an upgrade to cleartext HTTP/2 (h2c) is tried. Redirected requests use the same requested version. `HTTP_1_0` cannot be requested, it is only reported for servers answering with HTTP/1.0.

HTTP/1.1 requests are sent via `HttpURLConnection`, HTTP/2 requests via the JDK's `java.net.http.HttpClient`. Everything else works the same for both, including proxies, TLS checks, redirects and downloads, with these differences for HTTP/2:

- **Module path**: if your application uses `module-info.java`, it needs `requires java.net.http;`
- **SOCKS proxies** are not supported, only HTTP proxies
- **Proxy authentication** for `https://` URLs uses Basic authentication, which the JDK blocks by default for tunnels. Start the JVM with `-Djdk.http.auth.tunneling.disabledSchemes=` to allow it
- **Read timeout**: applies until the response headers are received, not between later data packets of the body
- **`HttpRequest.cancel()`** has no effect
- **Status message**: HTTP/2 has no reason phrase, so `getHttpCodeMessage()` returns the standard text, e.g. "Not Found"
- **Header names** of the response are lower case. `getHeaders()` is case insensitive, so `get("Content-Type")` still works
- **Connection-specific request headers** (`Connection`, `Keep-Alive`, `Upgrade`, `Transfer-Encoding`, ...) are not allowed in HTTP/2 and are not sent; `Content-Length` and `Host` are set automatically

## TLS certificate checks

By default, server certificates are checked against the system's truststore. Another check is defined by a `TrustManager`, conveniently created by a `TlsCheckConfiguration` (the type enum is nested: `import de.soderer.network.TlsCheckConfiguration.TlsCheckConfigurationType;`):

```java
final TrustManager trustManager = new TlsCheckConfiguration(
		TlsCheckConfigurationType.TrustStoreFile, new File("truststore.p12"), "changeit".toCharArray(), true)
	.getTrustManager();

HttpUtilities.executeHttpRequest(request, Proxy.NO_PROXY, trustManager, false);
```

| Type | Trusted certificates |
|---|---|
| `SystemTrustStore` | The system's default truststore |
| `TrustStoreFile` | Only those of a truststore file (PKCS12 or JKS) |
| `AdditionalTrustStoreFile` | The system's truststore plus a truststore file, e.g. for a company CA |
| `SingleCertificate` | Only a single certificate from a PEM file |
| `RecordingToTrustStoreFile` | Trust on first use: the first certificate is saved to a truststore file, later only this one is accepted |
| `RecordingSingleCertificate` | Trust on first use, saving to a PEM file |
| `NoCheck` | All certificates. **Insecure**, only for test stages |

The trust managers are also available directly in the package `de.soderer.network.trustmanager`, e.g. `TrustManagerUtilities.createTrustManagerForKeyStore(file, password)`.

To trust a self-signed server certificate later, its certificate can be saved to a new truststore file:

```java
TrustManagerUtilities.createTrustStoreFile("myserver.local:8443", 443, new File("myserver.p12"), "changeit".toCharArray(), Proxy.NO_PROXY);
```

## TLS information

The package `de.soderer.network.tls` shows how a server is configured, also if its certificate is not valid:

```java
// null for the system's default proxy
final TlsInformation information = new TlsInformationCollector(null).collect("https://www.example.com");
System.out.println(information.version() + " " + information.cipherSuite());
System.out.println(information.problems());        // e.g. [EXPIRED, HOST_NAME_MISMATCH]
System.out.println(information.versionSupport());  // {TLSv1.3=ACCEPTED, TLSv1.2=ACCEPTED, TLSv1.1=REJECTED, TLSv1=REJECTED}

final TlsCertificate certificate = information.certificates().get(0);
System.out.println(certificate.getAlternativeNames() + " " + certificate.getValidUntil() + " " + certificate.getSha256Fingerprint());
```

If the handshake fails, `handshakeError()` contains the reason, and the list of certificates may be empty. An `IOException` is only thrown if there is no connection at all. It is not checked whether a certificate was revoked.

## Parse HTTP requests on server side

`HttpRequest.parseHttpRequestData` reads a raw HTTP/1.x request from a socket stream: request line, headers, cookies, URL and form parameters, multipart uploads and body (also chunked). Header block and body sizes are limited, and ambiguous requests that could be used for request smuggling are rejected.

```java
final String raw = "POST /orders?express=true HTTP/1.1\r\n"
		+ "Host: example.com\r\n"
		+ "Content-Type: application/x-www-form-urlencoded\r\n"
		+ "Content-Length: 18\r\n"
		+ "\r\n"
		+ "item=book&amount=2";

final HttpRequest request = HttpRequest.parseHttpRequestData(
		new ByteArrayInputStream(raw.getBytes(StandardCharsets.ISO_8859_1)), 5000);

System.out.println(request.getRequestMethod() + " " + request.getUrl()); // POST /orders?express=true
System.out.println(request.getUrlParameters());                         // {express=[true]}
System.out.println(request.getPostParameters());                        // {item=[book], amount=[2]}
```

For a socket, pass `socket.getInputStream()` and also set `socket.setSoTimeout(...)`, so a single stalled read cannot block forever.

## DNS queries

The package `de.soderer.network.dns` contains a small DNS client. Unlike `InetAddress` it supports all common record types including their TTL. By default, the DNS servers configured in the operating system are used.

```java
// Single record type
final DnsResponse response = new DnsClient().query("example.com", DnsRecordType.MX);
for (final DnsRecord dnsRecord : response.answers()) {
	System.out.println(dnsRecord.name() + " " + dnsRecord.ttlSeconds() + " " + dnsRecord.getTypeName() + " " + dnsRecord.value());
}

// Special DNS server
new DnsClient(List.of(new InetSocketAddress("192.168.0.1", 53))).withTimeoutMillis(1000);

// All information about the host of a URL, its zone, mail policies and the names of its IP addresses
final DnsInformation information = new DnsInformationCollector().collect("https://www.example.com/path");

// Additionally determine the resolver behind a forwarding DNS server like a router
final DnsResolver finalResolver = new DnsInformationCollector().withFinalResolverDetection(true).collect("https://www.example.com/path").finalResolver();
```

A name that does not exist is no exception, check `response.getResponseCodeName()` (`NXDOMAIN`). An `IOException` is thrown, if no DNS server answers.

DNS has no reliable query for "everything", so `DnsInformationCollector` queries all known types separately. Entries below other names, like further subdomains or DKIM keys, cannot be found without knowing their names.

The configured DNS server is often only a router, which forwards the queries. `DnsResolverFinder` determines the resolver at the end of this chain: it queries the special name `whoami.akamai.net` (or `o-o.myaddr.l.google.com`, if the former gives no result), whose name server answers with the IP address it was queried from. This is the outgoing address of the resolver, which may differ from the one configured in the router. Because of the additional queries to Akamai or Google, `DnsInformationCollector` only does this on request.

## DKIM keys

The package `de.soderer.network.dkim` looks up public DKIM keys (RSA and Ed25519) in DNS and compares them with private keys.

```java
final DkimKeyClient dkimKeyClient = new DkimKeyClient();

// Key of a known selector ("mail._domainkey.example.com"), null if there is none
final DkimKey key = dkimKeyClient.getKey("example.com", "mail");
System.out.println(key.getKeyType() + " " + key.getKeyBits() + " " + key.getProblems());

// Does the private key belong to it?
final PrivateKey privateKey = DkimPrivateKeyReader.readPrivateKey(Path.of("dkim.pem"), null);
System.out.println(key.matches(privateKey));

// Unknown selector: try the usual ones of common mail servers and providers
final DkimSearchResult result = dkimKeyClient.findKeys("example.com", null);
```

DNS cannot list the selectors of a domain, so a search only finds keys with usual selectors. The selector of a key in use is contained as `s=` in the header `DKIM-Signature` of every signed email.

Private keys are read from PEM files in the formats PKCS#8 (also encrypted) and PKCS#1 (not encrypted).

## Network tools

```java
// Can a TCP connection be built up? (optionally through a proxy, using CONNECT)
NetworkUtilities.testConnection("example.com", 443);
NetworkUtilities.testConnection("example.com", 443, 2000, proxy);

// Wake on LAN
NetworkUtilities.wakeOnLanPing("00:80:41:AE:FD:7E");

// Validation
NetworkUtilities.isValidIpV4("192.168.0.1");                      // true
NetworkUtilities.isValidIpV6("2001:db8::1");                      // true
NetworkUtilities.isValidEmail("alice@example.com");               // true
NetworkUtilities.isValidDomain("example.com");                    // true
NetworkUtilities.hostnamePatternMatches("api.example.com", "*.example.com"); // true

// TLS certificate chain of a server
final List<X509Certificate> certificates = NetworkUtilities.getTlsServerCertificates("example.com", 443);
```
