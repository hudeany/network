package de.soderer.network.tls;

import java.util.List;
import java.util.Map;
import java.util.Set;

/**
 * Information about the TLS connection to a server.
 *
 * @param host
 *            host name in ASCII form, or IP address
 * @param port
 *            the port
 * @param ipAddress
 *            the connected IP address, null if the connection goes through a proxy
 * @param version
 *            the TLS version negotiated, e.g. "TLSv1.3", null if the handshake failed
 * @param cipherSuite
 *            the cipher suite negotiated, null if the handshake failed
 * @param applicationProtocol
 *            the protocol negotiated by ALPN, e.g. "h2" for HTTP/2, null if the server did not choose one
 * @param handshakeError
 *            error message if the handshake failed, otherwise null. The certificates may be available nevertheless
 * @param certificates
 *            the certificates in the order sent by the server, its own one first, empty if there are none
 * @param trustError
 *            error message if the certificate chain is not trusted, otherwise null
 * @param versionSupport
 *            tells for every TLS version whether the server accepts it, newest version first
 * @param problems
 *            the problems found
 * @param durationMillis
 *            duration of all connections in milliseconds
 */
public record TlsInformation(String host, int port, String ipAddress, String version, String cipherSuite, String applicationProtocol, String handshakeError, List<TlsCertificate> certificates, String trustError,
		Map<String, TlsVersionSupport> versionSupport, Set<TlsProblem> problems, long durationMillis) {
	/**
	 * Returns whether usual clients can connect to the server.
	 *
	 * @return true if the handshake succeeded and there is no problem which is an error
	 */
	public boolean isSuccessful() {
		return handshakeError == null && problems.stream().noneMatch(TlsProblem::isError);
	}
}
