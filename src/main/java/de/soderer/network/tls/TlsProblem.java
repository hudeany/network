package de.soderer.network.tls;

/**
 * Finding about the TLS configuration of a server.
 */
public enum TlsProblem {
	/** The validity period of the server certificate has ended */
	EXPIRED(true),
	/** The validity period of the server certificate has not started yet */
	NOT_YET_VALID(true),
	/** The certificate of an authority sent by the server is outside of its validity period */
	CHAIN_CERTIFICATE_NOT_VALID(false),
	/** The server certificate was issued for other host names */
	HOST_NAME_MISMATCH(true),
	/** The server certificate contains no alternative names, which are mandatory for modern clients (RFC 9110) */
	NO_ALTERNATIVE_NAMES(true),
	/** The server certificate was not issued by an authority, but signed by itself, and is not trusted */
	SELF_SIGNED(true),
	/** The issuer of the last certificate sent is unknown: an intermediate certificate is missing, or it is a private authority */
	ISSUER_UNKNOWN(true),
	/** The certificate chain is not trusted for another reason */
	NOT_TRUSTED(true),
	/** RSA key with less than 2048 bits or elliptic curve key with less than 224 bits */
	WEAK_KEY(false),
	/** A certificate is signed with MD5 or SHA-1 */
	WEAK_SIGNATURE(false),
	/** The server accepts TLS 1.0 or TLS 1.1, which are deprecated (RFC 8996) */
	OUTDATED_VERSION_ACCEPTED(false);

	private final boolean error;

	TlsProblem(final boolean error) {
		this.error = error;
	}

	/**
	 * Returns whether clients usually reject the connection because of this problem.
	 *
	 * @return true for an error, false for a warning
	 */
	public boolean isError() {
		return error;
	}
}
