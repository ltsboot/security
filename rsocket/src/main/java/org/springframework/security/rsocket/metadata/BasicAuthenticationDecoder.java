/*
 * Copyright 2019 the original author or authors.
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

package org.springframework.security.rsocket.metadata;

import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.util.Map;

import org.reactivestreams.Publisher;
import reactor.core.publisher.Flux;
import reactor.core.publisher.Mono;

import org.springframework.core.ResolvableType;
import org.springframework.core.codec.AbstractDecoder;
import org.springframework.core.codec.DecodingException;
import org.springframework.core.io.buffer.DataBuffer;
import org.springframework.core.io.buffer.DataBufferUtils;
import org.springframework.core.io.buffer.PooledDataBuffer;
import org.springframework.util.MimeType;

/**
 * Decodes {@link UsernamePasswordMetadata#BASIC_AUTHENTICATION_MIME_TYPE}
 *
 * @author Rob Winch
 * @since 5.2
 * @deprecated Basic Authentication did not evolve into a standard. Use Simple
 * Authentication instead.
 */
@Deprecated
public class BasicAuthenticationDecoder extends AbstractDecoder<UsernamePasswordMetadata> {

	private static final int MAX_IN_MEMORY_SIZE = 256 * 1024;

	public BasicAuthenticationDecoder() {
		super(UsernamePasswordMetadata.BASIC_AUTHENTICATION_MIME_TYPE);
	}

	@Override
	public Flux<UsernamePasswordMetadata> decode(Publisher<DataBuffer> input, ResolvableType elementType,
			MimeType mimeType, Map<String, Object> hints) {
		return Flux.from(input).map(this::decode).doOnDiscard(PooledDataBuffer.class, DataBufferUtils::release);
	}

	@Override
	public Mono<UsernamePasswordMetadata> decodeToMono(Publisher<DataBuffer> input, ResolvableType elementType,
			MimeType mimeType, Map<String, Object> hints) {
		return DataBufferUtils.join(input, MAX_IN_MEMORY_SIZE).map(this::decode).doOnDiscard(PooledDataBuffer.class,
				DataBufferUtils::release);
	}

	private UsernamePasswordMetadata decode(DataBuffer dataBuffer) {
		try {
			return decode(dataBuffer.asByteBuffer());
		}
		finally {
			DataBufferUtils.release(dataBuffer);
		}
	}

	private UsernamePasswordMetadata decode(ByteBuffer byteBuffer) {
		if (byteBuffer.remaining() < Integer.BYTES) {
			throw new DecodingException("Invalid username length");
		}
		int usernameSize = byteBuffer.getInt();
		if (usernameSize < 0 || usernameSize > byteBuffer.remaining()) {
			throw new DecodingException("Invalid username length");
		}
		byte[] usernameBytes = new byte[usernameSize];
		byteBuffer.get(usernameBytes);
		byte[] passwordBytes = new byte[byteBuffer.remaining()];
		byteBuffer.get(passwordBytes);
		String username = new String(usernameBytes, StandardCharsets.UTF_8);
		String password = new String(passwordBytes, StandardCharsets.UTF_8);
		return new UsernamePasswordMetadata(username, password);
	}

}
