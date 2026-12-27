package de.soderer.network.tls;

import java.io.File;
import java.io.FileInputStream;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.security.KeyStore;
import java.security.cert.X509Certificate;
import java.util.ArrayList;
import java.util.List;

/**
 * Certificates of a private authority, created by the keytool of the JDK.
 */
final class TestCertificates {
	private static final String PASSWORD = "changeit";

	final TlsCertificate root;
	final TlsCertificate intermediate;
	final TlsCertificate server;
	/** 1024 bit key, and signed with SHA-1 */
	final TlsCertificate weak;

	private final File keystoreFile;

	TestCertificates() throws Exception {
		final File directory = Files.createTempDirectory("soderer-network-certificates").toFile();
		keystoreFile = new File(directory, "certificates.p12");

		execute("-genkeypair", "-alias", "root", "-keyalg", "Ed25519", "-dname", "CN=Test Root", "-ext", "bc:c", "-validity", "30");
		execute("-genkeypair", "-alias", "intermediate", "-keyalg", "RSA", "-keysize", "2048", "-dname", "CN=Test Intermediate", "-ext", "bc:c", "-validity", "30", "-signer", "root");
		execute("-genkeypair", "-alias", "server", "-keyalg", "EC", "-groupname", "secp256r1", "-dname", "CN=www.example.com", "-ext", "san=dns:www.example.com,dns:*.wild.example.com,ip:2001:db8::1,email:a@example.com",
				"-validity", "10", "-signer", "intermediate");
		execute("-genkeypair", "-alias", "weak", "-keyalg", "RSA", "-keysize", "1024", "-dname", "CN=weak.example.com", "-ext", "san=dns:weak.example.com", "-validity", "10", "-signer", "intermediate", "-sigalg", "SHA1withRSA");

		final KeyStore keyStore = KeyStore.getInstance("PKCS12");
		try (InputStream inputStream = new FileInputStream(keystoreFile)) {
			keyStore.load(inputStream, PASSWORD.toCharArray());
		}
		root = new TlsCertificate((X509Certificate) keyStore.getCertificate("root"));
		intermediate = new TlsCertificate((X509Certificate) keyStore.getCertificate("intermediate"));
		server = new TlsCertificate((X509Certificate) keyStore.getCertificate("server"));
		weak = new TlsCertificate((X509Certificate) keyStore.getCertificate("weak"));

		keystoreFile.delete();
		directory.delete();
	}

	private void execute(final String... arguments) throws Exception {
		final List<String> command = new ArrayList<>(List.of(System.getProperty("java.home") + File.separator + "bin" + File.separator + "keytool"));
		command.addAll(List.of(arguments));
		command.addAll(List.of("-storetype", "PKCS12", "-keystore", keystoreFile.getAbsolutePath(), "-storepass", PASSWORD, "-keypass", PASSWORD));
		final Process process = new ProcessBuilder(command).redirectErrorStream(true).start();
		final String output = new String(process.getInputStream().readAllBytes(), StandardCharsets.UTF_8);
		if (process.waitFor() != 0) {
			throw new IllegalStateException("Command failed: " + String.join(" ", command) + "\n" + output);
		}
	}
}
