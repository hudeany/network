package de.soderer.network.dkim;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.io.IOException;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Base64;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;

import org.junit.jupiter.api.Test;

import de.soderer.network.dns.DnsClient;
import de.soderer.network.dns.DnsRecord;
import de.soderer.network.dns.DnsRecordType;
import de.soderer.network.dns.DnsResponse;

/**
 * Tests of {@link DkimKeyClient} and {@link DkimKey} without network access.
 */
@SuppressWarnings("static-method")
public class DkimKeyClientTest {
	/** DNS client answering from a map instead of sending queries */
	private static class TestDnsClient extends DnsClient {
		private final Map<String, List<DnsRecord>> records = new LinkedHashMap<>();
		private String failingName = null;
		private String wildcardText = null;
		private boolean denySubtree = false;

		TestDnsClient() throws IOException {
			super(List.of(new InetSocketAddress(InetAddress.getLoopbackAddress(), 1)));
		}

		TestDnsClient withText(final String name, final String... texts) {
			for (final String text : texts) {
				records.computeIfAbsent(name, key -> new ArrayList<>()).add(new DnsRecord(name, DnsRecordType.TXT.getCode(), 60, "\"" + text + "\""));
			}
			return this;
		}

		@Override
		public DnsResponse query(final String name, final DnsRecordType type) {
			int responseCode = DnsResponse.NO_ERROR;
			List<DnsRecord> answers = records.get(name);
			if (name.equals(failingName)) {
				responseCode = DnsResponse.SERVER_FAILURE;
			} else if (answers == null && wildcardText != null && name.contains("._domainkey.")) {
				answers = List.of(new DnsRecord(name, DnsRecordType.TXT.getCode(), 60, "\"" + wildcardText + "\""));
			} else if (answers == null && (!name.startsWith("_domainkey.") || denySubtree)) {
				responseCode = DnsResponse.NAME_ERROR;
			}
			return new DnsResponse(null, responseCode, false, false, answers == null ? List.of() : answers, List.of());
		}
	}

	private static KeyPair createKeyPair(final String algorithm, final int bits) throws Exception {
		final KeyPairGenerator generator = KeyPairGenerator.getInstance(algorithm);
		if (bits > 0) {
			generator.initialize(bits);
		}
		return generator.generateKeyPair();
	}

	private static String base64(final byte[] data) {
		return Base64.getEncoder().encodeToString(data);
	}

	private static DkimKey parse(final String... recordTexts) {
		return new DkimKey("example.com", "s1", List.of(recordTexts), null);
	}

	@Test
	public void testRsaKey() throws Exception {
		final KeyPair keyPair = createKeyPair("RSA", 2048);
		final String keyText = base64(keyPair.getPublic().getEncoded());
		// Long keys are split into several texts, and may contain blanks
		final TestDnsClient dnsClient = new TestDnsClient().withText("s1._domainkey.example.com", "v=DKIM1; k=rsa; t=s; p=" + keyText.substring(0, 200) + "\" \"" + keyText.substring(200, 250) + "  " + keyText.substring(250));
		final DkimKey key = new DkimKeyClient(dnsClient).getKey(" example.com. ", "S1");

		assertEquals("example.com", key.getDomain());
		assertEquals("s1", key.getSelector());
		assertEquals("s1._domainkey.example.com", key.getRecordName());
		assertEquals(DkimKey.KEY_TYPE_RSA, key.getKeyType());
		assertEquals(2048, key.getKeyBits());
		assertEquals(keyPair.getPublic(), key.getPublicKey());
		assertEquals(Set.of(), key.getProblems());
		assertTrue(key.isUsable());
		assertNull(key.getAliasTarget());
		assertTrue(key.toString().startsWith("s1._domainkey.example.com: v=DKIM1"));

		assertTrue(key.matches(keyPair.getPrivate()));
		assertFalse(key.matches(createKeyPair("RSA", 2048).getPrivate()));
		assertFalse(key.matches(createKeyPair("Ed25519", 0).getPrivate()));
	}

	@Test
	public void testRsaKeyInPkcs1Format() throws Exception {
		final KeyPair keyPair = createKeyPair("RSA", 1024);
		final byte[] encodedKey = keyPair.getPublic().getEncoded();
		// Without the ASN.1 header of the usual format
		final DkimKey key = parse("p=" + base64(Arrays.copyOfRange(encodedKey, 22, encodedKey.length)));
		assertEquals(keyPair.getPublic(), key.getPublicKey());
		assertTrue(key.matches(keyPair.getPrivate()));
		assertEquals(Set.of(DkimProblem.KEY_WEAK), key.getProblems());
		assertTrue(key.isUsable());
	}

	@Test
	public void testEd25519Key() throws Exception {
		final KeyPair keyPair = createKeyPair("Ed25519", 0);
		final byte[] encodedKey = keyPair.getPublic().getEncoded();
		final DkimKey key = parse("v=DKIM1; k=ed25519; p=" + base64(Arrays.copyOfRange(encodedKey, 12, encodedKey.length)));
		assertEquals(256, key.getKeyBits());
		assertTrue(key.matches(keyPair.getPrivate()));
		assertFalse(key.matches(createKeyPair("Ed25519", 0).getPrivate()));
		assertFalse(key.matches(createKeyPair("RSA", 1024).getPrivate()));
	}

	@Test
	public void testExampleOfRfc8463() {
		assertEquals(Set.of(), parse("v=DKIM1; k=ed25519; p=11qYAYKxCrfVS/7TyWQHOg7hcvPapiMlrwIaaPcHURo=").getProblems());
	}

	@Test
	public void testProblems() throws Exception {
		final String keyText = base64(createKeyPair("RSA", 2048).getPublic().getEncoded());
		assertEquals(Set.of(DkimProblem.REVOKED), parse("v=DKIM1; p=").getProblems());
		assertEquals(Set.of(DkimProblem.INVALID_RECORD), parse("v=DKIM1; k=rsa").getProblems());
		assertEquals(Set.of(DkimProblem.INVALID_RECORD), parse("v=DKIM2; p=" + keyText).getProblems());
		assertEquals(Set.of(DkimProblem.UNSUPPORTED_KEY_TYPE), parse("k=dsa; p=" + keyText).getProblems());
		assertEquals(Set.of(DkimProblem.INVALID_KEY), parse("p=AAAA").getProblems());
		assertEquals(Set.of(DkimProblem.INVALID_KEY), parse("p=*").getProblems());
		assertEquals(Set.of(DkimProblem.INVALID_KEY), parse("k=ed25519; p=" + keyText).getProblems());
		assertEquals(Set.of(DkimProblem.KEY_TOO_SHORT), parse("p=" + base64(createKeyPair("RSA", 512).getPublic().getEncoded())).getProblems());
		assertEquals(Set.of(DkimProblem.ONLY_SHA1_ALLOWED), parse("h=sha1; p=" + keyText).getProblems());
		assertEquals(Set.of(), parse("h=sha1:SHA256; s=email; p=" + keyText).getProblems());
		assertEquals(Set.of(), parse("s=*; p=" + keyText).getProblems());
		assertEquals(Set.of(DkimProblem.NOT_FOR_EMAIL), parse("s=tlsrpt; p=" + keyText).getProblems());
		assertEquals(Set.of(DkimProblem.TEST_MODE), parse("t=y:s; p=" + keyText).getProblems());
		assertEquals(Set.of(DkimProblem.MULTIPLE_RECORDS), parse("p=" + keyText, "p=").getProblems());

		final DkimKey revokedKey = parse("v=DKIM1; p=");
		assertFalse(revokedKey.isUsable());
		assertEquals(0, revokedKey.getKeyBits());
		assertFalse(revokedKey.matches(createKeyPair("RSA", 1024).getPrivate()));
	}

	@Test
	public void testAliasAndOtherTexts() throws Exception {
		final TestDnsClient dnsClient = new TestDnsClient().withText("s1._domainkey.example.com", "v=spf1 -all", "v=DKIM1; p=").withText("s2._domainkey.example.com", "something else");
		dnsClient.records.get("s1._domainkey.example.com").add(0, new DnsRecord("s1._domainkey.example.com", DnsRecordType.CNAME.getCode(), 60, "s1.provider.example"));
		final DkimKey key = new DkimKeyClient(dnsClient).getKey("example.com", "s1._domainkey.example.com");
		assertEquals("s1.provider.example", key.getAliasTarget());
		assertEquals("v=DKIM1; p=", key.getRecordText());
		assertNull(new DkimKeyClient(dnsClient).getKey("example.com", "s2"));
		assertNull(new DkimKeyClient(dnsClient).getKey("example.com", "s3"));
	}

	@Test
	public void testFindKeys() throws Exception {
		final TestDnsClient dnsClient = new TestDnsClient().withText("google._domainkey.example.com", "v=DKIM1; p=").withText("own.part._domainkey.example.com", "v=DKIM1; p=");
		dnsClient.failingName = "default._domainkey.example.com";
		final DkimSearchResult result = new DkimKeyClient(dnsClient).findKeys("example.com", null);
		assertEquals("example.com", result.domain());
		assertEquals(dnsClient.getServers(), result.dnsServers());
		assertEquals(List.of("google"), result.keys().stream().map(DkimKey::getSelector).toList());
		assertEquals(Map.of("default", "SERVFAIL"), result.failedSelectors());
		assertEquals(DkimKeyClient.getCommonSelectors(), result.searchedSelectors());
		assertNull(result.wildcardRecordText());
		assertFalse(result.noKeysExist());
		assertTrue(result.durationMillis() >= 0);

		assertEquals(1, new DkimKeyClient(dnsClient).findKeys("example.com", List.of("own.part", "OWN.part")).keys().size());
		assertEquals(DkimKeyClient.getCommonSelectors().size(), new DkimKeyClient(dnsClient).findKeys("example.com", List.of()).searchedSelectors().size());
	}

	@Test
	public void testWildcardRecord() throws Exception {
		final TestDnsClient dnsClient = new TestDnsClient().withText("s1._domainkey.example.com", "v=DKIM1; p=AAAA");
		dnsClient.wildcardText = "v=DKIM1; p=";
		final DkimSearchResult result = new DkimKeyClient(dnsClient).findKeys("example.com", List.of("s1", "s2"));
		assertEquals("v=DKIM1; p=", result.wildcardRecordText());
		assertEquals(List.of("s1"), result.keys().stream().map(DkimKey::getSelector).toList());
	}

	@Test
	public void testNoKeysExist() throws Exception {
		final TestDnsClient dnsClient = new TestDnsClient();
		dnsClient.denySubtree = true;
		assertTrue(new DkimKeyClient(dnsClient).findKeys("example.com", null).noKeysExist());
		// The statement of the server is obviously wrong, if there is a key
		dnsClient.withText("google._domainkey.example.com", "v=DKIM1; p=");
		assertFalse(new DkimKeyClient(dnsClient).findKeys("example.com", null).noKeysExist());
	}

	@Test
	public void testInvalidParameters() throws Exception {
		final DkimKeyClient client = new DkimKeyClient(new TestDnsClient());
		assertThrows(IllegalArgumentException.class, () -> client.getKey(null, "s1"));
		for (final String selector : new String[] { null, "", "a b", "a..b", ".a", "-a", "a/b" }) {
			assertThrows(IllegalArgumentException.class, () -> client.getKey("example.com", selector), "Selector: " + selector);
		}
		assertNotNull(DkimKeyClient.getCommonSelectors());
	}

	@Test
	public void testFindKeyWithYearSelector() throws Exception {
		final TestDnsClient dnsClient = new TestDnsClient().withText("dkim-2021._domainkey.example.com", "v=DKIM1; p=").withText("mail2020._domainkey.example.com", "v=DKIM1; p=");
		final List<String> selectors = new DkimKeyClient(dnsClient).findKeys("example.com", null).keys().stream().map(DkimKey::getSelector).toList();
		assertEquals(2, selectors.size());
		assertTrue(selectors.contains("dkim-2021"));
		assertTrue(selectors.contains("mail2020"));
	}

	@Test
	public void testTextOfDnsRecord() {
		assertEquals("a\"b\\c d\u00FC\u001Bz", new DnsRecord("a", 16, 1, "\"a\\\"b\\\\c \" \"d\\195\\188\\027z\"").getText());
		assertEquals("1.2.3.4", new DnsRecord("a", 1, 1, "1.2.3.4").getText());
	}
}
