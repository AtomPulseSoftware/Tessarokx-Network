#pragma once

#include <algorithm>
#include <cctype>
#include <climits>
#include <cstdint>
#include <map>
#include <string>
#include <utility>

#include <openssl/evp.h>
#include <openssl/sha.h>
#include <openssl/ssl.h>

class Web
{
public:
	// Call after FNetS::Listen() has established the TLS connection.
	static int Accept(SSL *ssl)
	{
		if (!ssl)
			return 1;

		std::string line;
		std::size_t bytesRead = 0;
		if (!ReadLine(ssl, line, bytesRead) || line.compare(0, 4, "GET ") != 0 ||
			line.size() < 14 || line.compare(line.size() - 9, 9, " HTTP/1.1") != 0)
			return 2;

		std::map<std::string, std::string> headers;
		for (;;)
		{
			if (!ReadLine(ssl, line, bytesRead))
				return 2;
			if (line.empty())
				break;
			const std::size_t colon = line.find(':');
			if (colon == std::string::npos || colon == 0)
				return 2;
			const std::string name = Lower(Trim(line.substr(0, colon)));
			const std::string value = Trim(line.substr(colon + 1));
			if (name.empty())
				return 2;
			auto inserted = headers.emplace(name, value);
			if (!inserted.second)
				inserted.first->second += "," + value;
		}

		const std::string key = headers["sec-websocket-key"];
		if (!HasToken(headers["upgrade"], "websocket") ||
			!HasToken(headers["connection"], "upgrade") ||
			headers["sec-websocket-version"] != "13" || !ValidKey(key))
			return 3;

		const std::string input = key + "258EAFA5-E914-47DA-95CA-C5AB0DC85B11";
		unsigned char digest[SHA_DIGEST_LENGTH];
		if (!SHA1(reinterpret_cast<const unsigned char *>(input.data()), input.size(), digest))
			return 4;
		unsigned char encoded[EVP_ENCODE_LENGTH(SHA_DIGEST_LENGTH)];
		const int encodedLength = EVP_EncodeBlock(encoded, digest, SHA_DIGEST_LENGTH);
		if (encodedLength <= 0)
			return 4;

		const std::string response =
			"HTTP/1.1 101 Switching Protocols\r\n"
			"Upgrade: websocket\r\n"
			"Connection: Upgrade\r\n"
			"Sec-WebSocket-Accept: " +
			std::string(reinterpret_cast<char *>(encoded), static_cast<std::size_t>(encodedLength)) +
			"\r\n\r\n";
		return WriteAll(ssl, response.data(), response.size()) ? 0 : 5;
	}

	// Returns 0 with a text message, 1 when the peer closes, or -1 on error.
	static int ReceiveText(SSL *ssl, std::string &message,
						   std::size_t maxMessageSize = 1024 * 1024)
	{
		if (!ssl)
			return -1;

		for (;;)
		{
			unsigned char header[2];
			if (!ReadAll(ssl, header, sizeof(header)))
				return -1;
			const bool final = (header[0] & 0x80) != 0;
			const unsigned char opcode = header[0] & 0x0f;
			const bool control = opcode >= 8;
			if ((header[0] & 0x70) != 0 ||
				(opcode != 1 && opcode != 8 && opcode != 9 && opcode != 10) ||
				!final || (header[1] & 0x80) == 0)
				return -1;

			std::uint64_t size = header[1] & 0x7f;
			if (control && size > 125)
				return -1;
			if (size == 126)
			{
				unsigned char length[2];
				if (!ReadAll(ssl, length, sizeof(length)))
					return -1;
				size = (static_cast<std::uint64_t>(length[0]) << 8) | length[1];
				if (size < 126)
					return -1;
			}
			else if (size == 127)
			{
				unsigned char length[8];
				if (!ReadAll(ssl, length, sizeof(length)))
					return -1;
				if (length[0] & 0x80)
					return -1;
				size = 0;
				for (unsigned char byte : length)
					size = (size << 8) | byte;
				if (size <= 65535)
					return -1;
			}
			if ((control && size > 125) || size > maxMessageSize ||
				size > static_cast<std::uint64_t>(std::string().max_size()) ||
				(opcode == 8 && size == 1))
				return -1;

			unsigned char mask[4];
			if (!ReadAll(ssl, mask, sizeof(mask)))
				return -1;
			std::string payload(static_cast<std::size_t>(size), '\0');
			if (size && !ReadAll(ssl, &payload[0], payload.size()))
				return -1;
			for (std::size_t i = 0; i < payload.size(); ++i)
				payload[i] ^= static_cast<char>(mask[i % 4]);

			if (opcode == 8)
			{
				if (SendFrame(ssl, 8, payload.data(), payload.size()) != 0)
					return -1;
				return 1;
			}
			if (opcode == 9)
			{
				if (SendFrame(ssl, 10, payload.data(), payload.size()) != 0)
					return -1;
				continue;
			}
			if (opcode == 10)
				continue;

			message = std::move(payload);
			return 0;
		}
	}

	static int SendText(SSL *ssl, const std::string &message)
	{
		return SendFrame(ssl, 1, message.data(), message.size());
	}

private:
	static bool ReadAll(SSL *ssl, void *data, std::size_t size)
	{
		char *bytes = static_cast<char *>(data);
		std::size_t received = 0;
		while (received < size)
		{
			const int result = SSL_read(ssl, bytes + received,
										static_cast<int>(std::min<std::size_t>(size - received, INT_MAX)));
			if (result <= 0)
				return false;
			received += static_cast<std::size_t>(result);
		}
		return true;
	}

	static bool WriteAll(SSL *ssl, const void *data, std::size_t size)
	{
		const char *bytes = static_cast<const char *>(data);
		std::size_t sent = 0;
		while (sent < size)
		{
			const int result = SSL_write(ssl, bytes + sent,
										 static_cast<int>(std::min<std::size_t>(size - sent, INT_MAX)));
			if (result <= 0)
				return false;
			sent += static_cast<std::size_t>(result);
		}
		return true;
	}

	static bool ReadLine(SSL *ssl, std::string &line, std::size_t &totalBytes)
	{
		line.clear();
		for (;;)
		{
			char character;
			if (!ReadAll(ssl, &character, 1) || ++totalBytes > 8192)
				return false;
			if (character == '\n')
			{
				if (line.empty() || line.back() != '\r')
					return false;
				line.pop_back();
				return true;
			}
			if (line.size() >= 4096)
				return false;
			line.push_back(character);
		}
	}

	static std::string Trim(const std::string &value)
	{
		const std::size_t begin = value.find_first_not_of(" \t");
		if (begin == std::string::npos)
			return {};
		const std::size_t end = value.find_last_not_of(" \t");
		return value.substr(begin, end - begin + 1);
	}

	static std::string Lower(std::string value)
	{
		std::transform(value.begin(), value.end(), value.begin(),
					   [](unsigned char ch) { return static_cast<char>(std::tolower(ch)); });
		return value;
	}

	static bool HasToken(const std::string &value, const std::string &token)
	{
		const std::string lower = Lower(value);
		std::size_t begin = 0;
		for (;;)
		{
			const std::size_t end = lower.find(',', begin);
			if (Trim(lower.substr(begin, end == std::string::npos ? end : end - begin)) == token)
				return true;
			if (end == std::string::npos)
				return false;
			begin = end + 1;
		}
	}

	static bool ValidKey(const std::string &key)
	{
		if (key.size() != 24 || key[22] != '=' || key[23] != '=')
			return false;
		unsigned char decoded[18];
		return EVP_DecodeBlock(decoded, reinterpret_cast<const unsigned char *>(key.data()),
							   static_cast<int>(key.size())) == 18;
	}

	static int SendFrame(SSL *ssl, unsigned char opcode, const void *data, std::size_t size)
	{
		if (!ssl || (size && !data) || (opcode >= 8 && size > 125))
			return 1;

		std::string frame;
		if (size > frame.max_size() - 10)
			return 1;
		frame.reserve(size + 10);
		frame.push_back(static_cast<char>(0x80 | opcode));
		if (size <= 125)
			frame.push_back(static_cast<char>(size));
		else if (size <= 65535)
		{
			frame.push_back(static_cast<char>(126));
			frame.push_back(static_cast<char>((size >> 8) & 0xff));
			frame.push_back(static_cast<char>(size & 0xff));
		}
		else
		{
			frame.push_back(static_cast<char>(127));
			for (int shift = 56; shift >= 0; shift -= 8)
				frame.push_back(static_cast<char>((static_cast<std::uint64_t>(size) >> shift) & 0xff));
		}
		if (size)
			frame.append(static_cast<const char *>(data), size);
		return WriteAll(ssl, frame.data(), frame.size()) ? 0 : 2;
	}
};
