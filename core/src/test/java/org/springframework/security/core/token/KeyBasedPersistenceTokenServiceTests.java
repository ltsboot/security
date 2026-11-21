/*
 * Copyright 2002-2016 the original author or authors.
 * Modifications Copyright 2026 the ltsboot contributors.
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *      https://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */

package org.springframework.security.core.token;

import java.io.IOException;
import java.io.InputStream;
import java.security.SecureRandom;
import java.util.Date;

import org.junit.jupiter.api.Test;

import org.springframework.asm.ClassReader;
import org.springframework.asm.ClassVisitor;
import org.springframework.asm.MethodVisitor;
import org.springframework.asm.Opcodes;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatIllegalArgumentException;

/**
 * Tests {@link KeyBasedPersistenceTokenService}.
 *
 * @author Ben Alex
 */
public class KeyBasedPersistenceTokenServiceTests {

	private KeyBasedPersistenceTokenService getService() {
		SecureRandomFactoryBean fb = new SecureRandomFactoryBean();
		KeyBasedPersistenceTokenService service = new KeyBasedPersistenceTokenService();
		service.setServerSecret("MY:SECRET$$$#");
		service.setServerInteger(454545);
		try {
			SecureRandom rnd = fb.getObject();
			service.setSecureRandom(rnd);
			service.afterPropertiesSet();
		}
		catch (Exception ex) {
			throw new RuntimeException(ex);
		}
		return service;
	}

	@Test
	public void testOperationWithSimpleExtendedInformation() {
		KeyBasedPersistenceTokenService service = getService();
		Token token = service.allocateToken("Hello world");
		Token result = service.verifyToken(token.getKey());
		assertThat(result).isEqualTo(token);
	}

	@Test
	public void testOperationWithComplexExtendedInformation() {
		KeyBasedPersistenceTokenService service = getService();
		Token token = service.allocateToken("Hello:world:::");
		Token result = service.verifyToken(token.getKey());
		assertThat(result).isEqualTo(token);
	}

	@Test
	public void testOperationWithEmptyRandomNumber() {
		KeyBasedPersistenceTokenService service = getService();
		service.setPseudoRandomNumberBytes(0);
		Token token = service.allocateToken("Hello:world:::");
		Token result = service.verifyToken(token.getKey());
		assertThat(result).isEqualTo(token);
	}

	@Test
	public void testOperationWithNoExtendedInformation() {
		KeyBasedPersistenceTokenService service = getService();
		Token token = service.allocateToken("");
		Token result = service.verifyToken(token.getKey());
		assertThat(result).isEqualTo(token);
	}

	@Test
	public void testOperationWithMissingKey() {
		KeyBasedPersistenceTokenService service = getService();
		assertThatIllegalArgumentException().isThrownBy(() -> {
			Token token = new DefaultToken("", new Date().getTime(), "");
			service.verifyToken(token.getKey());
		});
	}

	@Test
	public void testOperationWithTamperedKey() {
		KeyBasedPersistenceTokenService service = getService();
		Token goodToken = service.allocateToken("");
		String fake = goodToken.getKey().toUpperCase();
		Token token = new DefaultToken(fake, new Date().getTime(), "");
		assertThatIllegalArgumentException().isThrownBy(() -> service.verifyToken(token.getKey()));
	}

	/**
	 * The key signature must be compared in constant time. Timing is not reliably
	 * observable in a unit test, so assert that the class compares via
	 * {@code MessageDigest.isEqual} rather than {@code String.equals} on the signature.
	 */
	@Test
	public void verifyTokenUsesConstantTimeComparison() throws IOException {
		boolean[] calls = new boolean[1];
		try (InputStream in = KeyBasedPersistenceTokenService.class
				.getResourceAsStream("KeyBasedPersistenceTokenService.class")) {
			new ClassReader(in).accept(new ClassVisitor(Opcodes.ASM9) {
				@Override
				public MethodVisitor visitMethod(int access, String name, String desc, String sig, String[] ex) {
					return new MethodVisitor(Opcodes.ASM9) {
						@Override
						public void visitMethodInsn(int op, String owner, String n, String d, boolean itf) {
							if (owner.equals("java/security/MessageDigest") && n.equals("isEqual")) {
								calls[0] = true;
							}
						}
					};
				}
			}, ClassReader.SKIP_DEBUG);
		}
		assertThat(calls[0]).isTrue();
	}

}
