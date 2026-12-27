package de.soderer.network.dkim;

import java.io.IOException;
import java.math.BigInteger;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.GeneralSecurityException;
import java.security.InvalidKeyException;
import java.security.KeyFactory;
import java.security.PrivateKey;
import java.security.PublicKey;
import java.security.interfaces.RSAPrivateCrtKey;
import java.security.spec.PKCS8EncodedKeySpec;
import java.security.spec.RSAPublicKeySpec;
import java.util.Arrays;
import java.util.Base64;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

import javax.crypto.Cipher;
import javax.crypto.EncryptedPrivateKeyInfo;
import javax.crypto.SecretKeyFactory;
import javax.crypto.spec.PBEKeySpec;

/**
 * Reads private DKIM keys (RSA and Ed25519) from files.
 *
 * <p>
 * Supported are PEM files in the formats PKCS#8 ("PRIVATE KEY", also with password as "ENCRYPTED PRIVATE KEY")
 * and PKCS#1 ("RSA PRIVATE KEY", without password), and the same formats without PEM header as Base64 or binary data.
 * </p>
 */
public final class DkimPrivateKeyReader {
	/** Much more than needed for any key, prevents reading a huge file selected by mistake */
	private static final int MAX_FILE_SIZE = 1024 * 1024;

	private static final Pattern PEM_PATTERN = Pattern.compile("-----BEGIN ([A-Z0-9 ]*PRIVATE KEY)-----(.*?)-----END \\1-----", Pattern.DOTALL);

	/** Version and ASN.1 algorithm identifier, which PKCS#8 adds in front of a PKCS#1 key */
	private static final byte[] PKCS8_RSA_HEADER = { 0x02, 0x01, 0x00, 0x30, 0x0D, 0x06, 0x09, 0x2A, (byte) 0x86, 0x48, (byte) 0x86, (byte) 0xF7, 0x0D, 0x01, 0x01, 0x01, 0x05, 0x00 };

	private DkimPrivateKeyReader() {
		// Only static methods
	}

	/**
	 * Reads a private key from a file.
	 *
	 * @param file
	 *            the key file
	 * @param password
	 *            the password, null or empty if the key is not encrypted
	 * @return the private key
	 * @throws IOException
	 *             if the file cannot be read
	 * @throws PasswordRequiredException
	 *             if the key is encrypted, but no password is given
	 * @throws GeneralSecurityException
	 *             if the file contains no supported private key or the password is wrong
	 */
	public static PrivateKey readPrivateKey(final Path file, final char[] password) throws IOException, GeneralSecurityException {
		if (Files.size(file) > MAX_FILE_SIZE) {
			throw new InvalidKeyException("File is too large for a private key");
		}
		return readPrivateKey(Files.readAllBytes(file), password);
	}

	/**
	 * Reads a private key from the content of a key file, see {@link #readPrivateKey(Path, char[])}.
	 *
	 * @param keyFileData
	 *            content of the key file
	 * @param password
	 *            the password, null or empty if the key is not encrypted
	 * @return the private key
	 * @throws PasswordRequiredException
	 *             if the key is encrypted, but no password is given
	 * @throws GeneralSecurityException
	 *             if the data contains no supported private key or the password is wrong
	 */
	public static PrivateKey readPrivateKey(final byte[] keyFileData, final char[] password) throws GeneralSecurityException {
		final String text = new String(keyFileData, StandardCharsets.ISO_8859_1);
		final Matcher matcher = PEM_PATTERN.matcher(text);
		if (matcher.find()) {
			final String pemType = matcher.group(1);
			final String pemContent = matcher.group(2);
			if (pemContent.contains("ENCRYPTED")) {
				throw new InvalidKeyException("Old encrypted PEM format is not supported, convert the file by: openssl pkcs8 -topk8 -in old.pem -out new.pem");
			} else if (!"PRIVATE KEY".equals(pemType) && !"RSA PRIVATE KEY".equals(pemType) && !"ENCRYPTED PRIVATE KEY".equals(pemType)) {
				throw new InvalidKeyException("Unsupported key format '" + pemType + "'");
			}
			return decodePrivateKey(decodeBase64(pemContent), password);
		} else if (text.contains("-----BEGIN ")) {
			throw new InvalidKeyException("File contains no private key");
		} else if (keyFileData.length > 0 && keyFileData[0] == 0x30 && !text.matches("[A-Za-z0-9+/=\\s]+")) {
			return decodePrivateKey(keyFileData, password);
		} else {
			return decodePrivateKey(decodeBase64(text), password);
		}
	}

	private static byte[] decodeBase64(final String text) throws InvalidKeyException {
		try {
			return Base64.getDecoder().decode(text.replaceAll("\\s+", ""));
		} catch (final IllegalArgumentException e) {
			throw new InvalidKeyException("File contains no private key", e);
		}
	}

	private static PrivateKey decodePrivateKey(final byte[] keyData, final char[] password) throws GeneralSecurityException {
		// The format is detected by the data itself: PKCS#8 and PKCS#1 start with a version number, an encrypted key does not
		final EncryptedPrivateKeyInfo encryptedPrivateKeyInfo = parseEncryptedKey(keyData);
		if (encryptedPrivateKeyInfo != null) {
			return decodePlainPrivateKey(decrypt(encryptedPrivateKeyInfo, password));
		} else {
			return decodePlainPrivateKey(keyData);
		}
	}

	private static EncryptedPrivateKeyInfo parseEncryptedKey(final byte[] keyData) {
		try {
			return new EncryptedPrivateKeyInfo(keyData);
		} catch (@SuppressWarnings("unused") final IOException e) {
			return null;
		}
	}

	private static byte[] decrypt(final EncryptedPrivateKeyInfo encryptedPrivateKeyInfo, final char[] password) throws GeneralSecurityException {
		if (password == null || password.length == 0) {
			throw new PasswordRequiredException();
		}
		// For PBES2 only the parameters contain the name of the real algorithm, e.g. "PBEWithHmacSHA256AndAES_256"
		final String algorithm = "PBES2".equals(encryptedPrivateKeyInfo.getAlgName()) || "1.2.840.113549.1.5.13".equals(encryptedPrivateKeyInfo.getAlgName())
				? encryptedPrivateKeyInfo.getAlgParameters().toString()
				: encryptedPrivateKeyInfo.getAlgName();
		final PBEKeySpec keySpec = new PBEKeySpec(password);
		try {
			final Cipher cipher = Cipher.getInstance(algorithm);
			cipher.init(Cipher.DECRYPT_MODE, SecretKeyFactory.getInstance(algorithm).generateSecret(keySpec), encryptedPrivateKeyInfo.getAlgParameters());
			return cipher.doFinal(encryptedPrivateKeyInfo.getEncryptedData());
		} catch (final GeneralSecurityException e) {
			throw new InvalidKeyException("Private key cannot be decrypted, the password may be wrong", e);
		} finally {
			keySpec.clearPassword();
		}
	}

	private static PrivateKey decodePlainPrivateKey(final byte[] keyData) throws GeneralSecurityException {
		for (final String algorithm : new String[] { "RSA", "Ed25519" }) {
			try {
				return KeyFactory.getInstance(algorithm).generatePrivate(new PKCS8EncodedKeySpec(keyData));
			} catch (@SuppressWarnings("unused") final GeneralSecurityException e) {
				// Try the next format
			}
		}
		try {
			// PKCS#1 key, converted to PKCS#8
			final byte[] pkcs8Data = encodeAsn1(0x30, DkimKey.concat(PKCS8_RSA_HEADER, encodeAsn1(0x04, keyData)));
			return KeyFactory.getInstance("RSA").generatePrivate(new PKCS8EncodedKeySpec(pkcs8Data));
		} catch (final GeneralSecurityException e) {
			throw new InvalidKeyException("File contains no RSA or Ed25519 private key", e);
		}
	}

	/**
	 * Encodes an ASN.1 element (DER).
	 */
	static byte[] encodeAsn1(final int tag, final byte[] content) {
		final byte[] header;
		if (content.length < 0x80) {
			header = new byte[] { (byte) tag, (byte) content.length };
		} else {
			byte[] lengthBytes = BigInteger.valueOf(content.length).toByteArray();
			if (lengthBytes[0] == 0) {
				lengthBytes = Arrays.copyOfRange(lengthBytes, 1, lengthBytes.length);
			}
			header = DkimKey.concat(new byte[] { (byte) tag, (byte) (0x80 | lengthBytes.length) }, lengthBytes);
		}
		return DkimKey.concat(header, content);
	}

	/**
	 * Creates the DNS record text for a private key, e.g. to publish or correct it.
	 *
	 * @param privateKey
	 *            the private key
	 * @return the text like "v=DKIM1; k=rsa; p=...", null if the public key cannot be derived (only possible for usual RSA keys)
	 * @throws GeneralSecurityException
	 *             if the key is invalid
	 */
	public static String createRecordText(final PrivateKey privateKey) throws GeneralSecurityException {
		if (privateKey instanceof RSAPrivateCrtKey) {
			final RSAPrivateCrtKey rsaPrivateKey = (RSAPrivateCrtKey) privateKey;
			final PublicKey publicKey = KeyFactory.getInstance("RSA").generatePublic(new RSAPublicKeySpec(rsaPrivateKey.getModulus(), rsaPrivateKey.getPublicExponent()));
			return "v=DKIM1; k=rsa; p=" + Base64.getEncoder().encodeToString(publicKey.getEncoded());
		} else {
			return null;
		}
	}

	/**
	 * Thrown if a password is needed to read a private key.
	 */
	public static class PasswordRequiredException extends InvalidKeyException {
		private static final long serialVersionUID = 5296207114538923046L;

		/**
		 * Creates the exception.
		 */
		public PasswordRequiredException() {
			super("Private key is encrypted, a password is required");
		}
	}
}
