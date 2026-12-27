package de.soderer.network.dkim;

import java.math.BigInteger;
import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.KeyFactory;
import java.security.PrivateKey;
import java.security.PublicKey;
import java.security.Signature;
import java.security.interfaces.RSAKey;
import java.security.spec.X509EncodedKeySpec;
import java.util.Arrays;
import java.util.Base64;
import java.util.EnumSet;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;

/**
 * Public DKIM key published in DNS as TXT record "selector._domainkey.domain" (RFC 6376 and RFC 8463).
 */
public final class DkimKey {
	/** Key type RSA */
	public static final String KEY_TYPE_RSA = "rsa";
	/** Key type Ed25519 (RFC 8463) */
	public static final String KEY_TYPE_ED25519 = "ed25519";

	private static final int MINIMUM_RSA_KEY_BITS = 1024;
	private static final int RECOMMENDED_RSA_KEY_BITS = 2048;

	/** ASN.1 header of an Ed25519 public key, the DNS record only contains the 32 key bytes following it */
	private static final byte[] ED25519_PUBLIC_KEY_HEADER = { 0x30, 0x2A, 0x30, 0x05, 0x06, 0x03, 0x2B, 0x65, 0x70, 0x03, 0x21, 0x00 };
	private static final int ED25519_KEY_LENGTH = 32;

	/** ASN.1 algorithm identifier of RSA keys */
	private static final byte[] RSA_ALGORITHM_IDENTIFIER = { 0x30, 0x0D, 0x06, 0x09, 0x2A, (byte) 0x86, 0x48, (byte) 0x86, (byte) 0xF7, 0x0D, 0x01, 0x01, 0x01, 0x05, 0x00 };

	private final String domain;
	private final String selector;
	private final String recordText;
	private final String aliasTarget;
	private final String keyType;
	private final PublicKey publicKey;
	private final Set<DkimProblem> problems = EnumSet.noneOf(DkimProblem.class);

	/**
	 * Parses the DKIM record of a selector.
	 *
	 * @param domain
	 *            the signing domain
	 * @param selector
	 *            the selector
	 * @param recordTexts
	 *            the DKIM records found, at least one
	 * @param aliasTarget
	 *            the name an alias (CNAME) refers to, null if the record belongs to the domain itself
	 */
	DkimKey(final String domain, final String selector, final List<String> recordTexts, final String aliasTarget) {
		this.domain = domain;
		this.selector = selector;
		recordText = recordTexts.get(0);
		this.aliasTarget = aliasTarget;
		if (recordTexts.size() > 1) {
			problems.add(DkimProblem.MULTIPLE_RECORDS);
		}

		final Map<String, String> tags = parseTags(recordText);
		keyType = tags.getOrDefault("k", KEY_TYPE_RSA).toLowerCase(Locale.ROOT);
		publicKey = parsePublicKey(tags);

		if (!"DKIM1".equals(tags.getOrDefault("v", "DKIM1"))) {
			problems.add(DkimProblem.INVALID_RECORD);
		}
		if (tags.containsKey("h") && !containsListItem(tags.get("h"), "sha256")) {
			problems.add(DkimProblem.ONLY_SHA1_ALLOWED);
		}
		if (tags.containsKey("s") && !containsListItem(tags.get("s"), "*") && !containsListItem(tags.get("s"), "email")) {
			problems.add(DkimProblem.NOT_FOR_EMAIL);
		}
		if (containsListItem(tags.getOrDefault("t", ""), "y")) {
			problems.add(DkimProblem.TEST_MODE);
		}
	}

	private PublicKey parsePublicKey(final Map<String, String> tags) {
		final String keyText = tags.get("p");
		if (keyText == null) {
			problems.add(DkimProblem.INVALID_RECORD);
			return null;
		} else if (keyText.isEmpty()) {
			problems.add(DkimProblem.REVOKED);
			return null;
		} else if (!KEY_TYPE_RSA.equals(keyType) && !KEY_TYPE_ED25519.equals(keyType)) {
			problems.add(DkimProblem.UNSUPPORTED_KEY_TYPE);
			return null;
		}

		try {
			final byte[] keyData = Base64.getDecoder().decode(keyText);
			if (KEY_TYPE_RSA.equals(keyType)) {
				final PublicKey rsaPublicKey = decodeRsaPublicKey(keyData);
				final int keyBits = ((RSAKey) rsaPublicKey).getModulus().bitLength();
				if (keyBits < MINIMUM_RSA_KEY_BITS) {
					problems.add(DkimProblem.KEY_TOO_SHORT);
				} else if (keyBits < RECOMMENDED_RSA_KEY_BITS) {
					problems.add(DkimProblem.KEY_WEAK);
				}
				return rsaPublicKey;
			} else if (keyData.length == ED25519_KEY_LENGTH) {
				return KeyFactory.getInstance("Ed25519").generatePublic(new X509EncodedKeySpec(concat(ED25519_PUBLIC_KEY_HEADER, keyData)));
			}
		} catch (@SuppressWarnings("unused") final GeneralSecurityException | IllegalArgumentException e) {
			// Reported as problem below
		}
		problems.add(DkimProblem.INVALID_KEY);
		return null;
	}

	private static PublicKey decodeRsaPublicKey(final byte[] keyData) throws GeneralSecurityException {
		final KeyFactory keyFactory = KeyFactory.getInstance("RSA");
		try {
			// Usual format (SubjectPublicKeyInfo)
			return keyFactory.generatePublic(new X509EncodedKeySpec(keyData));
		} catch (@SuppressWarnings("unused") final GeneralSecurityException e) {
			// The text of RFC 6376 only mentions the bare RSAPublicKey (PKCS#1), which some generators use
			final byte[] bitString = DkimPrivateKeyReader.encodeAsn1(0x03, concat(new byte[] { 0 }, keyData));
			return keyFactory.generatePublic(new X509EncodedKeySpec(DkimPrivateKeyReader.encodeAsn1(0x30, concat(RSA_ALGORITHM_IDENTIFIER, bitString))));
		}
	}

	static byte[] concat(final byte[] first, final byte[] second) {
		final byte[] result = Arrays.copyOf(first, first.length + second.length);
		System.arraycopy(second, 0, result, first.length, second.length);
		return result;
	}

	/**
	 * Checks whether a TXT record looks like a DKIM key. Other texts are found, if a wildcard record exists for the domain.
	 */
	static boolean isDkimRecord(final String text) {
		final Map<String, String> tags = parseTags(text);
		return tags.containsKey("p") || tags.getOrDefault("v", "").toUpperCase(Locale.ROOT).startsWith("DKIM");
	}

	/**
	 * Parses a list like "v=DKIM1; k=rsa; p=...". Blanks are of no importance in all supported tags, also within the key.
	 */
	private static Map<String, String> parseTags(final String text) {
		final Map<String, String> tags = new LinkedHashMap<>();
		for (final String part : text.split(";")) {
			final int separatorIndex = part.indexOf('=');
			if (separatorIndex > 0) {
				tags.putIfAbsent(part.substring(0, separatorIndex).trim(), part.substring(separatorIndex + 1).replaceAll("\\s+", ""));
			}
		}
		return tags;
	}

	private static boolean containsListItem(final String list, final String item) {
		return Arrays.asList(list.toLowerCase(Locale.ROOT).split(":")).contains(item);
	}

	/**
	 * Returns the signing domain.
	 *
	 * @return the domain
	 */
	public String getDomain() {
		return domain;
	}

	/**
	 * Returns the selector, which distinguishes multiple keys of a domain.
	 *
	 * @return the selector
	 */
	public String getSelector() {
		return selector;
	}

	/**
	 * Returns the name of the DNS record.
	 *
	 * @return "selector._domainkey.domain"
	 */
	public String getRecordName() {
		return DkimKeyClient.getRecordName(domain, selector);
	}

	/**
	 * Returns the content of the DNS record.
	 *
	 * @return the text, e.g. "v=DKIM1; k=rsa; p=..."
	 */
	public String getRecordText() {
		return recordText;
	}

	/**
	 * Returns the name containing the real record, if the domain only refers to it by an alias (CNAME). This is
	 * usual if a mail provider manages the keys.
	 *
	 * @return the target of the alias, null if there is no alias
	 */
	public String getAliasTarget() {
		return aliasTarget;
	}

	/**
	 * Returns the key type.
	 *
	 * @return {@link #KEY_TYPE_RSA}, {@link #KEY_TYPE_ED25519} or an unsupported type
	 */
	public String getKeyType() {
		return keyType;
	}

	/**
	 * Returns the public key.
	 *
	 * @return the key, null if there is no valid one, see {@link #getProblems()}
	 */
	public PublicKey getPublicKey() {
		return publicKey;
	}

	/**
	 * Returns the length of the key.
	 *
	 * @return the number of bits, 0 if there is no valid key
	 */
	public int getKeyBits() {
		if (publicKey instanceof RSAKey) {
			final BigInteger modulus = ((RSAKey) publicKey).getModulus();
			return modulus.bitLength();
		} else {
			return publicKey == null ? 0 : ED25519_KEY_LENGTH * 8;
		}
	}

	/**
	 * Returns the problems found in the record.
	 *
	 * @return the problems, empty if there is none
	 */
	public Set<DkimProblem> getProblems() {
		return Set.copyOf(problems);
	}

	/**
	 * Checks whether mail receivers can use this key.
	 *
	 * @return false, if there is any problem with {@link DkimProblem#isError()}
	 */
	public boolean isUsable() {
		return problems.stream().noneMatch(DkimProblem::isError);
	}

	/**
	 * Checks whether a private key belongs to this public key, by verifying a test signature.
	 *
	 * @param privateKey
	 *            the private key, see {@link DkimPrivateKeyReader}
	 * @return true, if both keys belong together. False also if this record contains no valid key
	 * @throws GeneralSecurityException
	 *             if the private key cannot be used to create a signature
	 */
	public boolean matches(final PrivateKey privateKey) throws GeneralSecurityException {
		if (publicKey == null || privateKey instanceof RSAKey != publicKey instanceof RSAKey) {
			return false;
		}
		if (publicKey instanceof RSAKey && !((RSAKey) publicKey).getModulus().equals(((RSAKey) privateKey).getModulus())) {
			return false;
		}
		// Also checks that the private key is complete and not damaged
		final byte[] testData = "DKIM key test".getBytes(StandardCharsets.US_ASCII);
		final Signature signature = Signature.getInstance(publicKey instanceof RSAKey ? "SHA256withRSA" : "Ed25519");
		signature.initSign(privateKey);
		signature.update(testData);
		final byte[] signatureData = signature.sign();
		signature.initVerify(publicKey);
		signature.update(testData);
		return signature.verify(signatureData);
	}

	@Override
	public String toString() {
		return getRecordName() + ": " + recordText;
	}
}
