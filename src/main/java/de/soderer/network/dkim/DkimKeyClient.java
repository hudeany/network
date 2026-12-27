package de.soderer.network.dkim;

import java.io.IOException;
import java.math.BigInteger;
import java.security.SecureRandom;
import java.time.Year;
import java.util.ArrayList;
import java.util.Collection;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Map.Entry;
import java.util.Set;
import java.util.concurrent.ExecutionException;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;

import de.soderer.network.NetworkUtilities;
import de.soderer.network.PunycodeCodec;
import de.soderer.network.dns.DnsClient;
import de.soderer.network.dns.DnsRecord;
import de.soderer.network.dns.DnsRecordType;
import de.soderer.network.dns.DnsResponse;

/**
 * Looks up public DKIM keys in DNS.
 *
 * <p>
 * DNS cannot list the selectors of a domain, a key is only found if its selector is known. It is contained as
 * "s=" in the header "DKIM-Signature" of every signed email. Without a known selector, {@link #findKeys(String, Collection)}
 * tries the usual ones of common mail servers and providers.
 * </p>
 */
public class DkimKeyClient {
	private static final int PARALLEL_QUERIES = 8;

	/** First year of the selectors containing a year */
	private static final int FIRST_YEAR = 2020;

	private static final List<String> COMMON_SELECTORS = List.of(
			// Mail servers and general names
			"default", "dkim", "mail", "email", "smtp", "mta", "mx", "key", "key1", "key2", "dkim1", "dkim2", "mail1", "mail2", "s", "s1", "s2", "s3", "k1", "k2", "k3", "x", "server", "relay", "main", "primary", "test",
			"rsa", "rsa1", "rsa2048", "ed25519", "ed", "s1024", "s2048", "dkim-rsa", "dkim-ed25519", "20161025", "20210112", "20221208", "20230601",
			// Google Workspace, Microsoft 365, Apple, Fastmail, Proton, Zoho
			"google", "selector1", "selector2", "sig1", "fm1", "fm2", "fm3", "mesmtp", "protonmail", "protonmail2", "protonmail3", "zoho", "zmail",
			// Hosting providers
			"s1-ionos", "s2-ionos", "strato-dkim-0002", "strato-dkim-0003", "titan1", "titan2", "hostingermail1", "hostingermail2", "hostingermail-a", "hostingermail-b", "hostingermail-c", "mbo0001", "mbo0002", "mbo0003", "mbo0004",
			// Mailing services
			"mandrill", "mte1", "mte2", "smtpapi", "m1", "mailjet", "brevo1", "brevo2", "cm", "pm", "pic", "krs", "mg", "sm", "scph", "everlytickey1", "everlytickey2", "hs1", "hs2", "klaviyo", "kl", "kl2", "zendesk1", "zendesk2", "mxvault", "turbo-smtp", "cleverreach", "resend");

	private final DnsClient dnsClient;

	/**
	 * Creates a client using the DNS servers configured in the operating system.
	 *
	 * @throws IOException
	 *             if no DNS server is configured
	 */
	public DkimKeyClient() throws IOException {
		this(new DnsClient());
	}

	/**
	 * Creates a client using the given DNS client.
	 *
	 * @param dnsClient
	 *            the DNS client
	 */
	public DkimKeyClient(final DnsClient dnsClient) {
		this.dnsClient = dnsClient;
	}

	/**
	 * Returns the usual selectors of common mail servers and providers, including those containing a recent year.
	 *
	 * @return the selectors
	 */
	public static List<String> getCommonSelectors() {
		final Set<String> selectors = new LinkedHashSet<>(COMMON_SELECTORS);
		for (int year = Year.now().getValue(); year >= FIRST_YEAR; year--) {
			for (final String prefix : new String[] { "", "dkim", "dkim-", "mail", "mail-", "s", "k", "rsa-", "ed-" }) {
				selectors.add(prefix + year);
			}
		}
		return new ArrayList<>(selectors);
	}

	/**
	 * Returns the name of the DNS record for a DKIM key.
	 *
	 * @param domain
	 *            the signing domain
	 * @param selector
	 *            the selector
	 * @return "selector._domainkey.domain"
	 */
	public static String getRecordName(final String domain, final String selector) {
		return selector + "._domainkey." + domain;
	}

	/**
	 * Looks up the key of a single selector.
	 *
	 * @param domain
	 *            the signing domain
	 * @param selector
	 *            the selector. A complete record name "selector._domainkey.domain" is accepted, too
	 * @return the key, which may have problems (see {@link DkimKey#getProblems()}), or null if there is no DKIM record
	 * @throws IllegalArgumentException
	 *             if domain or selector are not valid
	 * @throws IOException
	 *             if the DNS server could not answer the query
	 */
	public DkimKey getKey(final String domain, final String selector) throws IOException {
		final String asciiDomain = normalizeDomain(domain);
		final String normalizedSelector = normalizeSelector(selector);
		final DnsResponse response = dnsClient.query(getRecordName(asciiDomain, normalizedSelector), DnsRecordType.TXT);
		if (response.responseCode() != DnsResponse.NO_ERROR && response.responseCode() != DnsResponse.NAME_ERROR) {
			throw new IOException(response.getResponseCodeName());
		}

		final List<String> recordTexts = new ArrayList<>();
		String aliasTarget = null;
		for (final DnsRecord dnsRecord : response.answers()) {
			if (dnsRecord.getType() == DnsRecordType.CNAME) {
				// The last one, if there are several aliases in succession
				aliasTarget = dnsRecord.value();
			} else if (dnsRecord.getType() == DnsRecordType.TXT && DkimKey.isDkimRecord(dnsRecord.getText())) {
				recordTexts.add(dnsRecord.getText());
			}
		}
		return recordTexts.isEmpty() ? null : new DkimKey(asciiDomain, normalizedSelector, recordTexts, aliasTarget);
	}

	/**
	 * Searches the keys of several selectors. This takes up to some seconds, so it should not be called in a GUI thread.
	 *
	 * @param domain
	 *            the signing domain
	 * @param selectors
	 *            the selectors, null or empty for {@link #getCommonSelectors()}
	 * @return the result
	 * @throws IllegalArgumentException
	 *             if domain or a selector are not valid
	 * @throws IOException
	 *             if no DNS server answered
	 * @throws InterruptedException
	 *             if the current thread is interrupted while waiting for the responses
	 */
	public DkimSearchResult findKeys(final String domain, final Collection<String> selectors) throws IOException, InterruptedException {
		final long start = System.nanoTime();
		final String asciiDomain = normalizeDomain(domain);
		final Set<String> searchedSelectors = new LinkedHashSet<>();
		for (final String selector : selectors == null || selectors.isEmpty() ? getCommonSelectors() : selectors) {
			searchedSelectors.add(normalizeSelector(selector));
		}

		// Also checks whether a DNS server is reachable at all, before many queries run into their timeouts
		final boolean noKeysExist = dnsClient.query("_domainkey." + asciiDomain, DnsRecordType.TXT).responseCode() == DnsResponse.NAME_ERROR;
		final String wildcardRecordText = getWildcardRecordText(asciiDomain);

		final List<DkimKey> keys = new ArrayList<>();
		final Map<String, String> failedSelectors = new LinkedHashMap<>();
		final ExecutorService executorService = Executors.newFixedThreadPool(PARALLEL_QUERIES, runnable -> {
			final Thread thread = new Thread(runnable, "DkimKeyClient");
			thread.setDaemon(true);
			return thread;
		});
		try {
			final Map<String, Future<DkimKey>> futures = new LinkedHashMap<>();
			for (final String selector : searchedSelectors) {
				futures.put(selector, executorService.submit(() -> getKey(asciiDomain, selector)));
			}
			for (final Entry<String, Future<DkimKey>> entry : futures.entrySet()) {
				try {
					final DkimKey key = entry.getValue().get();
					if (key != null && !key.getRecordText().equals(wildcardRecordText)) {
						keys.add(key);
					}
				} catch (final ExecutionException e) {
					failedSelectors.put(entry.getKey(), e.getCause().getMessage());
				}
			}
		} finally {
			executorService.shutdownNow();
		}

		// Some servers wrongly deny the existence of "_domainkey.domain", although there are names below it
		return new DkimSearchResult(asciiDomain, dnsClient.getServers(), List.copyOf(keys), List.copyOf(searchedSelectors), Collections.unmodifiableMap(failedSelectors),
				wildcardRecordText, noKeysExist && keys.isEmpty() && failedSelectors.isEmpty(), (System.nanoTime() - start) / 1_000_000L);
	}

	/**
	 * Looks up a random selector, which only exists if the domain returns a record for every selector.
	 */
	private String getWildcardRecordText(final String domain) {
		try {
			final DkimKey key = getKey(domain, "x" + new BigInteger(80, new SecureRandom()).toString(36));
			return key == null ? null : key.getRecordText();
		} catch (@SuppressWarnings("unused") final IOException e) {
			// Only additional information, the search itself is still possible
			return null;
		}
	}

	private static String normalizeDomain(final String domain) {
		if (NetworkUtilities.isBlank(domain)) {
			throw new IllegalArgumentException("Missing DKIM domain");
		}
		final String asciiDomain = PunycodeCodec.encodeDomainName(domain.trim());
		return asciiDomain.endsWith(".") ? asciiDomain.substring(0, asciiDomain.length() - 1) : asciiDomain;
	}

	private static String normalizeSelector(final String selector) {
		final String normalizedSelector = selector == null ? "" : selector.trim().toLowerCase(Locale.ROOT).replaceFirst("\\._domainkey(\\..*)?$", "");
		// A selector may consist of several parts separated by dots
		if (!normalizedSelector.matches("[a-z0-9_]([a-z0-9_-]*[a-z0-9_])?(\\.[a-z0-9_]([a-z0-9_-]*[a-z0-9_])?)*")) {
			throw new IllegalArgumentException("Invalid DKIM selector: '" + selector + "'");
		}
		return normalizedSelector;
	}
}
