package de.soderer.network.dkim;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.AlgorithmParameters;
import java.security.GeneralSecurityException;
import java.security.KeyPairGenerator;
import java.security.PrivateKey;
import java.util.Arrays;
import java.util.Base64;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Map.Entry;

import javax.crypto.Cipher;
import javax.crypto.EncryptedPrivateKeyInfo;
import javax.crypto.SecretKeyFactory;
import javax.crypto.spec.PBEKeySpec;

import org.junit.jupiter.api.Test;

import de.soderer.network.dkim.DkimPrivateKeyReader.PasswordRequiredException;

/**
 * Tests of {@link DkimPrivateKeyReader}.
 */
@SuppressWarnings("static-method")
public class DkimPrivateKeyReaderTest {
	private static final char[] PASSWORD = "secret".toCharArray();

	/** Key without any use besides this test, encrypted by OpenSSL with AES-256 (the JDK can read, but not create this format) */
	private static final String OPENSSL_KEY = "-----BEGIN PRIVATE KEY-----\n"
			+ "MC4CAQAwBQYDK2VwBCIEIBOXClN8N8pPMBTsSvb46+L2oF0xl7sDJCWs1b9CPl3l\n"
			+ "-----END PRIVATE KEY-----\n";
	private static final String OPENSSL_ENCRYPTED_KEY = "-----BEGIN ENCRYPTED PRIVATE KEY-----\n"
			+ "MIGbMFcGCSqGSIb3DQEFDTBKMCkGCSqGSIb3DQEFDDAcBAhT9Bq5QNFrjwICCAAw\n"
			+ "DAYIKoZIhvcNAgkFADAdBglghkgBZQMEASoEEIYSEsAC6LPh5bqu60Dpp+kEQD8U\n"
			+ "YTaKK0zu9iLwJaeui6oqKKs8ujUKrGpt2TuLuSX0getJ/6AhrePU9bFI74raRWyO\n"
			+ "/GCqEYaTYxSx1wXxh78=\n"
			+ "-----END ENCRYPTED PRIVATE KEY-----\n";

	private static PrivateKey createPrivateKey(final String algorithm) throws Exception {
		return KeyPairGenerator.getInstance(algorithm).generateKeyPair().getPrivate();
	}

	private static byte[] pem(final String type, final byte[] data) {
		return ("Comment\r\n-----BEGIN " + type + "-----\r\n" + Base64.getMimeEncoder().encodeToString(data) + "\r\n-----END " + type + "-----\r\n").getBytes(StandardCharsets.US_ASCII);
	}

	/** Removes the ASN.1 header, which PKCS#8 adds to the PKCS#1 format */
	private static byte[] toPkcs1(final PrivateKey privateKey) {
		return Arrays.copyOfRange(privateKey.getEncoded(), 26, privateKey.getEncoded().length);
	}

	private static byte[] encrypt(final PrivateKey privateKey, final String algorithm) throws Exception {
		final Cipher cipher = Cipher.getInstance(algorithm);
		cipher.init(Cipher.ENCRYPT_MODE, SecretKeyFactory.getInstance(algorithm).generateSecret(new PBEKeySpec(PASSWORD)));
		final AlgorithmParameters parameters = cipher.getParameters();
		return new EncryptedPrivateKeyInfo(parameters, cipher.doFinal(privateKey.getEncoded())).getEncoded();
	}

	@Test
	public void testUnencryptedFormats() throws Exception {
		final PrivateKey rsaKey = createPrivateKey("RSA");
		final PrivateKey ed25519Key = createPrivateKey("Ed25519");
		assertEquals(rsaKey, DkimPrivateKeyReader.readPrivateKey(pem("PRIVATE KEY", rsaKey.getEncoded()), null));
		assertEquals(rsaKey, DkimPrivateKeyReader.readPrivateKey(pem("RSA PRIVATE KEY", toPkcs1(rsaKey)), null));
		assertEquals(ed25519Key, DkimPrivateKeyReader.readPrivateKey(pem("PRIVATE KEY", ed25519Key.getEncoded()), null));
		// Without PEM header: binary and Base64. A needless password is ignored
		assertEquals(rsaKey, DkimPrivateKeyReader.readPrivateKey(rsaKey.getEncoded(), PASSWORD));
		assertEquals(rsaKey, DkimPrivateKeyReader.readPrivateKey(toPkcs1(rsaKey), null));
		assertEquals(rsaKey, DkimPrivateKeyReader.readPrivateKey(Base64.getMimeEncoder().encode(rsaKey.getEncoded()), null));
	}

	@Test
	public void testEncryptedFormats() throws Exception {
		final PrivateKey rsaKey = createPrivateKey("RSA");
		final PrivateKey opensslKey = DkimPrivateKeyReader.readPrivateKey(OPENSSL_KEY.getBytes(StandardCharsets.US_ASCII), null);
		final Map<byte[], PrivateKey> encryptedKeys = new LinkedHashMap<>();
		encryptedKeys.put(pem("ENCRYPTED PRIVATE KEY", encrypt(rsaKey, "PBEWithSHA1AndDESede")), rsaKey);
		encryptedKeys.put(OPENSSL_ENCRYPTED_KEY.getBytes(StandardCharsets.US_ASCII), opensslKey);
		for (final Entry<byte[], PrivateKey> encryptedKey : encryptedKeys.entrySet()) {
			final byte[] keyFileData = encryptedKey.getKey();
			assertEquals(encryptedKey.getValue(), DkimPrivateKeyReader.readPrivateKey(keyFileData, PASSWORD));
			assertThrows(PasswordRequiredException.class, () -> DkimPrivateKeyReader.readPrivateKey(keyFileData, null));
			assertThrows(PasswordRequiredException.class, () -> DkimPrivateKeyReader.readPrivateKey(keyFileData, new char[0]));
			assertThrows(GeneralSecurityException.class, () -> DkimPrivateKeyReader.readPrivateKey(keyFileData, "wrong".toCharArray()));
		}
	}

	@Test
	public void testInvalidFiles() {
		for (final String text : List.of("", "no key", "AAAA", "-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----",
				"-----BEGIN PRIVATE KEY-----\n***\n-----END PRIVATE KEY-----", "-----BEGIN EC PRIVATE KEY-----\nAAAA\n-----END EC PRIVATE KEY-----",
				"-----BEGIN RSA PRIVATE KEY-----\nProc-Type: 4,ENCRYPTED\n\nAAAA\n-----END RSA PRIVATE KEY-----")) {
			assertThrows(GeneralSecurityException.class, () -> DkimPrivateKeyReader.readPrivateKey(text.getBytes(StandardCharsets.US_ASCII), null), text);
		}
	}

	@Test
	public void testFile() throws Exception {
		final PrivateKey rsaKey = createPrivateKey("RSA");
		final Path file = Files.createTempFile("dkim", ".pem");
		try {
			Files.write(file, pem("PRIVATE KEY", rsaKey.getEncoded()));
			assertEquals(rsaKey, DkimPrivateKeyReader.readPrivateKey(file, null));
			Files.write(file, new byte[2 * 1024 * 1024]);
			assertThrows(GeneralSecurityException.class, () -> DkimPrivateKeyReader.readPrivateKey(file, null));
		} finally {
			Files.delete(file);
		}
	}

	@Test
	public void testCreateRecordText() throws Exception {
		final PrivateKey rsaKey = createPrivateKey("RSA");
		assertTrue(new DkimKey("example.com", "s1", List.of(DkimPrivateKeyReader.createRecordText(rsaKey)), null).matches(rsaKey));
		assertNull(DkimPrivateKeyReader.createRecordText(createPrivateKey("Ed25519")));
	}
}
