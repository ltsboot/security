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
import java.util.Arrays;
import java.util.Map;

import io.netty.buffer.PooledByteBufAllocator;
import org.junit.jupiter.api.Test;
import reactor.core.publisher.Flux;
import reactor.core.publisher.Mono;

import org.springframework.core.ResolvableType;
import org.springframework.core.codec.DecodingException;
import org.springframework.core.io.buffer.DataBuffer;
import org.springframework.core.io.buffer.DataBufferLimitException;
import org.springframework.core.io.buffer.DefaultDataBufferFactory;
import org.springframework.core.io.buffer.NettyDataBuffer;
import org.springframework.core.io.buffer.NettyDataBufferFactory;
import org.springframework.util.MimeType;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatExceptionOfType;

/**
 * @author Rob Winch
 */
public class BasicAuthenticationDecoderTests {

	private final BasicAuthenticationEncoder encoder = new BasicAuthenticationEncoder();

	private final BasicAuthenticationDecoder decoder = new BasicAuthenticationDecoder();

	private final DefaultDataBufferFactory factory = new DefaultDataBufferFactory();

	private final ResolvableType elementType = ResolvableType.forClass(UsernamePasswordMetadata.class);

	private final MimeType mimeType = UsernamePasswordMetadata.BASIC_AUTHENTICATION_MIME_TYPE;

	@Test
	public void basicAuthenticationWhenEncodedThenDecodes() {
		UsernamePasswordMetadata expectedCredentials = new UsernamePasswordMetadata("rob", "password");
		Map<String, Object> hints = null;
		DataBuffer dataBuffer = this.encoder.encodeValue(expectedCredentials, this.factory, this.elementType,
				this.mimeType, hints);
		UsernamePasswordMetadata actualCredentials = this.decoder
				.decodeToMono(Mono.just(dataBuffer), this.elementType, this.mimeType, hints).block();
		assertThat(actualCredentials).isEqualToComparingFieldByField(expectedCredentials);
	}

	@Test
	public void decodeWhenEncodedThenDecodes() {
		UsernamePasswordMetadata expectedCredentials = new UsernamePasswordMetadata("rob", "password");
		DataBuffer dataBuffer = this.encoder.encodeValue(expectedCredentials, this.factory, this.elementType,
				this.mimeType, null);
		UsernamePasswordMetadata actualCredentials = this.decoder
				.decode(Flux.just(dataBuffer), this.elementType, this.mimeType, null).blockFirst();
		assertThat(actualCredentials).isEqualToComparingFieldByField(expectedCredentials);
	}

	@Test
	public void decodeToMonoWhenEmptyUsernameAndPasswordThenDecodes() {
		UsernamePasswordMetadata expectedCredentials = new UsernamePasswordMetadata("", "");
		DataBuffer dataBuffer = this.encoder.encodeValue(expectedCredentials, this.factory, this.elementType,
				this.mimeType, null);
		UsernamePasswordMetadata actualCredentials = this.decoder
				.decodeToMono(Mono.just(dataBuffer), this.elementType, this.mimeType, null).block();
		assertThat(actualCredentials).isEqualToComparingFieldByField(expectedCredentials);
	}

	@Test
	public void decodeToMonoWhenEmptyPasswordThenDecodes() {
		UsernamePasswordMetadata expectedCredentials = new UsernamePasswordMetadata("user", "");
		DataBuffer dataBuffer = this.encoder.encodeValue(expectedCredentials, this.factory, this.elementType,
				this.mimeType, null);
		UsernamePasswordMetadata actualCredentials = this.decoder
				.decodeToMono(Mono.just(dataBuffer), this.elementType, this.mimeType, null).block();
		assertThat(actualCredentials).isEqualToComparingFieldByField(expectedCredentials);
	}

	@Test
	public void decodeToMonoWhenUsernameSizeMaxValueThenDecodingException() {
		DataBuffer dataBuffer = this.factory.wrap(ByteBuffer.allocate(4).putInt(Integer.MAX_VALUE).array());
		assertThatExceptionOfType(DecodingException.class).isThrownBy(
				() -> this.decoder.decodeToMono(Mono.just(dataBuffer), this.elementType, this.mimeType, null).block());
	}

	@Test
	public void decodeToMonoWhenUsernameSizeExceedsRemainingThenDecodingException() {
		byte[] bytes = ByteBuffer.allocate(8).putInt(10).put("user".getBytes(StandardCharsets.UTF_8)).array();
		DataBuffer dataBuffer = this.factory.wrap(bytes);
		assertThatExceptionOfType(DecodingException.class).isThrownBy(
				() -> this.decoder.decodeToMono(Mono.just(dataBuffer), this.elementType, this.mimeType, null).block());
	}

	@Test
	public void decodeToMonoWhenUsernameSizeNegativeThenDecodingException() {
		DataBuffer negativeOne = this.factory.wrap(ByteBuffer.allocate(4).putInt(-1).array());
		assertThatExceptionOfType(DecodingException.class).isThrownBy(
				() -> this.decoder.decodeToMono(Mono.just(negativeOne), this.elementType, this.mimeType, null).block());
		DataBuffer minValue = this.factory.wrap(ByteBuffer.allocate(4).putInt(Integer.MIN_VALUE).array());
		assertThatExceptionOfType(DecodingException.class).isThrownBy(
				() -> this.decoder.decodeToMono(Mono.just(minValue), this.elementType, this.mimeType, null).block());
	}

	@Test
	public void decodeToMonoWhenTruncatedBufferThenDecodingException() {
		DataBuffer empty = this.factory.wrap(new byte[0]);
		assertThatExceptionOfType(DecodingException.class).isThrownBy(
				() -> this.decoder.decodeToMono(Mono.just(empty), this.elementType, this.mimeType, null).block());
		DataBuffer threeBytes = this.factory.wrap(new byte[] { 0x00, 0x00, 0x01 });
		assertThatExceptionOfType(DecodingException.class).isThrownBy(
				() -> this.decoder.decodeToMono(Mono.just(threeBytes), this.elementType, this.mimeType, null).block());
	}

	@Test
	public void decodeWhenUsernameSizeMaxValueThenDecodingException() {
		DataBuffer dataBuffer = this.factory.wrap(ByteBuffer.allocate(4).putInt(Integer.MAX_VALUE).array());
		assertThatExceptionOfType(DecodingException.class).isThrownBy(
				() -> this.decoder.decode(Flux.just(dataBuffer), this.elementType, this.mimeType, null).blockFirst());
	}

	@Test
	public void decodeWhenUsernameSizeExceedsRemainingThenDecodingException() {
		byte[] bytes = ByteBuffer.allocate(8).putInt(10).put("user".getBytes(StandardCharsets.UTF_8)).array();
		DataBuffer dataBuffer = this.factory.wrap(bytes);
		assertThatExceptionOfType(DecodingException.class).isThrownBy(
				() -> this.decoder.decode(Flux.just(dataBuffer), this.elementType, this.mimeType, null).blockFirst());
	}

	@Test
	public void decodeWhenUsernameSizeNegativeThenDecodingException() {
		DataBuffer negativeOne = this.factory.wrap(ByteBuffer.allocate(4).putInt(-1).array());
		assertThatExceptionOfType(DecodingException.class).isThrownBy(
				() -> this.decoder.decode(Flux.just(negativeOne), this.elementType, this.mimeType, null).blockFirst());
	}

	@Test
	public void decodeWhenTruncatedBufferThenDecodingException() {
		DataBuffer threeBytes = this.factory.wrap(new byte[] { 0x00, 0x00, 0x01 });
		assertThatExceptionOfType(DecodingException.class).isThrownBy(
				() -> this.decoder.decode(Flux.just(threeBytes), this.elementType, this.mimeType, null).blockFirst());
	}

	@Test
	public void decodeToMonoWhenValidPooledBufferThenReleasesBuffer() {
		NettyDataBufferFactory pooledFactory = new NettyDataBufferFactory(PooledByteBufAllocator.DEFAULT);
		UsernamePasswordMetadata expectedCredentials = new UsernamePasswordMetadata("rob", "password");
		NettyDataBuffer dataBuffer = (NettyDataBuffer) this.encoder.encodeValue(expectedCredentials, pooledFactory,
				this.elementType, this.mimeType, null);
		UsernamePasswordMetadata actualCredentials = this.decoder
				.decodeToMono(Mono.just(dataBuffer), this.elementType, this.mimeType, null).block();
		assertThat(actualCredentials).isEqualToComparingFieldByField(expectedCredentials);
		assertThat(dataBuffer.getNativeBuffer().refCnt()).isZero();
	}

	@Test
	public void decodeToMonoWhenMalformedPooledBufferThenReleasesBuffer() {
		NettyDataBufferFactory pooledFactory = new NettyDataBufferFactory(PooledByteBufAllocator.DEFAULT);
		NettyDataBuffer dataBuffer = pooledFactory.allocateBuffer(4);
		dataBuffer.write(ByteBuffer.allocate(4).putInt(Integer.MAX_VALUE).array());
		assertThatExceptionOfType(DecodingException.class).isThrownBy(
				() -> this.decoder.decodeToMono(Mono.just(dataBuffer), this.elementType, this.mimeType, null).block());
		assertThat(dataBuffer.getNativeBuffer().refCnt()).isZero();
	}

	@Test
	public void decodeWhenValidPooledBufferThenReleasesBuffer() {
		NettyDataBufferFactory pooledFactory = new NettyDataBufferFactory(PooledByteBufAllocator.DEFAULT);
		UsernamePasswordMetadata expectedCredentials = new UsernamePasswordMetadata("rob", "password");
		NettyDataBuffer dataBuffer = (NettyDataBuffer) this.encoder.encodeValue(expectedCredentials, pooledFactory,
				this.elementType, this.mimeType, null);
		UsernamePasswordMetadata actualCredentials = this.decoder
				.decode(Flux.just(dataBuffer), this.elementType, this.mimeType, null).blockFirst();
		assertThat(actualCredentials).isEqualToComparingFieldByField(expectedCredentials);
		assertThat(dataBuffer.getNativeBuffer().refCnt()).isZero();
	}

	@Test
	public void decodeWhenMalformedPooledBufferThenReleasesBuffer() {
		NettyDataBufferFactory pooledFactory = new NettyDataBufferFactory(PooledByteBufAllocator.DEFAULT);
		NettyDataBuffer dataBuffer = pooledFactory.allocateBuffer(4);
		dataBuffer.write(ByteBuffer.allocate(4).putInt(Integer.MAX_VALUE).array());
		assertThatExceptionOfType(DecodingException.class).isThrownBy(
				() -> this.decoder.decode(Flux.just(dataBuffer), this.elementType, this.mimeType, null).blockFirst());
		assertThat(dataBuffer.getNativeBuffer().refCnt()).isZero();
	}

	@Test
	public void decodeToMonoWhenFragmentedFluxThenDecodesAndReleasesBuffers() {
		NettyDataBufferFactory pooledFactory = new NettyDataBufferFactory(PooledByteBufAllocator.DEFAULT);
		UsernamePasswordMetadata expectedCredentials = new UsernamePasswordMetadata("rob", "password");
		DataBuffer encoded = this.encoder.encodeValue(expectedCredentials, this.factory, this.elementType,
				this.mimeType, null);
		byte[] allBytes = new byte[encoded.readableByteCount()];
		encoded.read(allBytes);
		NettyDataBuffer part1 = pooledFactory.allocateBuffer(2);
		part1.write(Arrays.copyOfRange(allBytes, 0, 2));
		NettyDataBuffer part2 = pooledFactory.allocateBuffer(4);
		part2.write(Arrays.copyOfRange(allBytes, 2, 6));
		NettyDataBuffer part3 = pooledFactory.allocateBuffer(allBytes.length - 6);
		part3.write(Arrays.copyOfRange(allBytes, 6, allBytes.length));
		UsernamePasswordMetadata actualCredentials = this.decoder
				.decodeToMono(Flux.just(part1, part2, part3), this.elementType, this.mimeType, null).block();
		assertThat(actualCredentials).isEqualToComparingFieldByField(expectedCredentials);
		assertThat(part1.getNativeBuffer().refCnt()).isZero();
		assertThat(part2.getNativeBuffer().refCnt()).isZero();
		assertThat(part3.getNativeBuffer().refCnt()).isZero();
	}

	@Test
	public void decodeToMonoWhenFluxExceedsMaxInMemorySizeThenDataBufferLimitExceptionAndReleasesBuffers() {
		NettyDataBufferFactory pooledFactory = new NettyDataBufferFactory(PooledByteBufAllocator.DEFAULT);
		byte[] chunk = new byte[128 * 1024 + 1];
		NettyDataBuffer part1 = pooledFactory.allocateBuffer(chunk.length);
		part1.write(chunk);
		NettyDataBuffer part2 = pooledFactory.allocateBuffer(chunk.length);
		part2.write(chunk);
		assertThatExceptionOfType(DataBufferLimitException.class).isThrownBy(() -> this.decoder
				.decodeToMono(Flux.just(part1, part2), this.elementType, this.mimeType, null).block());
		assertThat(part1.getNativeBuffer().refCnt()).isZero();
		assertThat(part2.getNativeBuffer().refCnt()).isZero();
	}

}
