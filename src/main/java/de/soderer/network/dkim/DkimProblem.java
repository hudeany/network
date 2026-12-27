package de.soderer.network.dkim;

/**
 * Finding about a {@link DkimKey} published in DNS.
 */
public enum DkimProblem {
	/** The record is no valid DKIM record, e.g. because of a wrong version or missing key */
	INVALID_RECORD(true),
	/** More than one DKIM record exists for the selector, so mail receivers may use the wrong one */
	MULTIPLE_RECORDS(true),
	/** The key was withdrawn by an empty value, signatures with it are invalid */
	REVOKED(true),
	/** The key type is neither RSA nor Ed25519 */
	UNSUPPORTED_KEY_TYPE(true),
	/** The key data cannot be decoded */
	INVALID_KEY(true),
	/** RSA key with less than 1024 bits, which mail receivers must not accept (RFC 8301) */
	KEY_TOO_SHORT(true),
	/** RSA key with less than the recommended 2048 bits */
	KEY_WEAK(false),
	/** The record only allows the hash algorithm SHA-1, which mail receivers must not accept (RFC 8301) */
	ONLY_SHA1_ALLOWED(true),
	/** The record is not meant for emails */
	NOT_FOR_EMAIL(true),
	/** Test mode: mail receivers should treat invalid signatures like unsigned mails */
	TEST_MODE(false);

	private final boolean error;

	DkimProblem(final boolean error) {
		this.error = error;
	}

	/**
	 * Returns whether signatures with this key are not accepted because of this problem.
	 *
	 * @return true for an error, false for a warning
	 */
	public boolean isError() {
		return error;
	}
}
