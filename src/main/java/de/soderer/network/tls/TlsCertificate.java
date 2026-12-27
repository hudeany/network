package de.soderer.network.tls;

import java.net.InetAddress;
import java.net.UnknownHostException;
import java.security.GeneralSecurityException;
import java.security.MessageDigest;
import java.security.PublicKey;
import java.security.cert.CertificateParsingException;
import java.security.cert.X509Certificate;
import java.security.interfaces.ECKey;
import java.security.interfaces.EdECKey;
import java.security.interfaces.RSAKey;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Collection;
import java.util.HexFormat;
import java.util.List;
import java.util.Locale;

import de.soderer.network.NetworkUtilities;

/**
 * The data of an {@link X509Certificate} which is of interest for the reader.
 */
public final class TlsCertificate {
	private static final int ALTERNATIVE_NAME_TYPE_DNS = 2;
	private static final int ALTERNATIVE_NAME_TYPE_IP_ADDRESS = 7;

	private static final int MINIMUM_RSA_KEY_BITS = 2048;
	private static final int MINIMUM_EC_KEY_BITS = 224;

	private final X509Certificate certificate;

	/**
	 * Creates the description of a certificate.
	 *
	 * @param certificate
	 *            the certificate
	 */
	public TlsCertificate(final X509Certificate certificate) {
		this.certificate = certificate;
	}

	/**
	 * Returns the certificate itself.
	 *
	 * @return the certificate
	 */
	public X509Certificate getCertificate() {
		return certificate;
	}

	/**
	 * Returns the name of the owner.
	 *
	 * @return distinguished name like "CN=www.example.com, O=Example"
	 */
	public String getSubject() {
		return certificate.getSubjectX500Principal().toString();
	}

	/**
	 * Returns the name of the issuing authority.
	 *
	 * @return distinguished name like "CN=Example CA, O=Example, C=DE"
	 */
	public String getIssuer() {
		return certificate.getIssuerX500Principal().toString();
	}

	/**
	 * Returns the host names and IP addresses the certificate was issued for (subject alternative names).
	 *
	 * @return the names, possibly with a wildcard like "*.example.com", empty if there are none
	 */
	public List<String> getAlternativeNames() {
		final List<String> names = getAlternativeNames(ALTERNATIVE_NAME_TYPE_DNS);
		names.addAll(getAlternativeNames(ALTERNATIVE_NAME_TYPE_IP_ADDRESS));
		return names;
	}

	private List<String> getAlternativeNames(final int type) {
		final List<String> names = new ArrayList<>();
		try {
			final Collection<List<?>> alternativeNames = certificate.getSubjectAlternativeNames();
			if (alternativeNames != null) {
				for (final List<?> alternativeName : alternativeNames) {
					if (Integer.valueOf(type).equals(alternativeName.get(0))) {
						names.add(String.valueOf(alternativeName.get(1)));
					}
				}
			}
		} catch (@SuppressWarnings("unused") final CertificateParsingException e) {
			// Damaged names cannot be used by any client, so they are treated as missing
		}
		return names;
	}

	/**
	 * Checks whether the certificate was issued for a host. Like in browsers only the alternative names count, and a
	 * wildcard stands for exactly one label ("*.example.com" matches "www.example.com", but neither "example.com"
	 * nor "a.b.example.com").
	 *
	 * @param host
	 *            host name in ASCII form, or IP address
	 * @return true if the host matches
	 */
	public boolean matchesHost(final String host) {
		if (isIpAddress(host)) {
			for (final String alternativeName : getAlternativeNames(ALTERNATIVE_NAME_TYPE_IP_ADDRESS)) {
				if (isIpAddress(alternativeName) && isSameIpAddress(host, alternativeName)) {
					return true;
				}
			}
		} else {
			final String normalizedHost = host.toLowerCase(Locale.ROOT);
			for (final String alternativeName : getAlternativeNames(ALTERNATIVE_NAME_TYPE_DNS)) {
				final String normalizedName = alternativeName.toLowerCase(Locale.ROOT);
				if (normalizedName.equals(normalizedHost)) {
					return true;
				} else if (normalizedName.startsWith("*.") && normalizedHost.indexOf('.') > 0 && normalizedHost.substring(normalizedHost.indexOf('.')).equals(normalizedName.substring(1))) {
					return true;
				}
			}
		}
		return false;
	}

	private static boolean isIpAddress(final String text) {
		return NetworkUtilities.isValidIpV4(text) || NetworkUtilities.isValidIpV6(text);
	}

	private static boolean isSameIpAddress(final String ipAddress1, final String ipAddress2) {
		try {
			// No DNS lookup, because both are IP addresses. IPv6 addresses have several notations
			return InetAddress.getByName(ipAddress1).equals(InetAddress.getByName(ipAddress2));
		} catch (@SuppressWarnings("unused") final UnknownHostException e) {
			return false;
		}
	}

	/**
	 * Returns the start of the validity period.
	 *
	 * @return the start
	 */
	public Instant getValidFrom() {
		return certificate.getNotBefore().toInstant();
	}

	/**
	 * Returns the end of the validity period.
	 *
	 * @return the end
	 */
	public Instant getValidUntil() {
		return certificate.getNotAfter().toInstant();
	}

	/**
	 * Checks the validity period.
	 *
	 * @param time
	 *            the time to check
	 * @return true if the time is within the validity period
	 */
	public boolean isValidAt(final Instant time) {
		return !time.isBefore(getValidFrom()) && !time.isAfter(getValidUntil());
	}

	/**
	 * Returns the type of the public key.
	 *
	 * @return e.g. "RSA", "EC" or "Ed25519"
	 */
	public String getKeyType() {
		final PublicKey publicKey = certificate.getPublicKey();
		return publicKey instanceof final EdECKey edEcKey ? edEcKey.getParams().getName() : publicKey.getAlgorithm();
	}

	/**
	 * Returns the size of the public key.
	 *
	 * @return the size in bits, 0 if unknown or defined by the key type itself (e.g. Ed25519)
	 */
	public int getKeyBits() {
		final PublicKey publicKey = certificate.getPublicKey();
		if (publicKey instanceof final RSAKey rsaKey) {
			return rsaKey.getModulus().bitLength();
		} else if (publicKey instanceof final ECKey ecKey) {
			return ecKey.getParams().getOrder().bitLength();
		} else {
			return 0;
		}
	}

	/**
	 * Checks whether the public key is shorter than recommended.
	 *
	 * @return true if the key is too short
	 */
	public boolean hasWeakKey() {
		final int keyBits = getKeyBits();
		return keyBits > 0 && keyBits < (certificate.getPublicKey() instanceof RSAKey ? MINIMUM_RSA_KEY_BITS : MINIMUM_EC_KEY_BITS);
	}

	/**
	 * Returns the algorithm the issuer has signed the certificate with.
	 *
	 * @return e.g. "SHA256withRSA"
	 */
	public String getSignatureAlgorithm() {
		return certificate.getSigAlgName();
	}

	/**
	 * Checks whether the signature uses an outdated hash algorithm. The signature of a self-signed certificate is
	 * of no importance.
	 *
	 * @return true for MD5 and SHA-1
	 */
	public boolean hasWeakSignature() {
		final String signatureAlgorithm = getSignatureAlgorithm().toUpperCase(Locale.ROOT);
		return (signatureAlgorithm.startsWith("SHA1") || signatureAlgorithm.startsWith("MD")) && !isSelfSigned();
	}

	/**
	 * Returns the serial number.
	 *
	 * @return hexadecimal bytes separated by colons
	 */
	public String getSerialNumber() {
		return formatHex(certificate.getSerialNumber().toByteArray());
	}

	/**
	 * Returns the SHA-256 fingerprint, which identifies the certificate.
	 *
	 * @return hexadecimal bytes separated by colons
	 */
	public String getSha256Fingerprint() {
		try {
			return formatHex(MessageDigest.getInstance("SHA-256").digest(certificate.getEncoded()));
		} catch (final GeneralSecurityException e) {
			// Every JVM supports SHA-256, and the certificate was just decoded
			throw new IllegalStateException(e);
		}
	}

	private static String formatHex(final byte[] data) {
		return HexFormat.ofDelimiter(":").withUpperCase().formatHex(data);
	}

	/**
	 * Checks whether the certificate is signed with its own key, like root certificates and simple test certificates.
	 *
	 * @return true if the certificate is self-signed
	 */
	public boolean isSelfSigned() {
		if (!certificate.getSubjectX500Principal().equals(certificate.getIssuerX500Principal())) {
			return false;
		}
		try {
			certificate.verify(certificate.getPublicKey());
			return true;
		} catch (@SuppressWarnings("unused") final GeneralSecurityException e) {
			return false;
		}
	}
}
