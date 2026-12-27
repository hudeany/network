package de.soderer.network.tls;

/**
 * Tells whether a server accepts a TLS version.
 */
public enum TlsVersionSupport {
	/** The server accepts the version */
	ACCEPTED,
	/** The server rejects the version */
	REJECTED,
	/** The server did not answer in time */
	UNKNOWN
}
