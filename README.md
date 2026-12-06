Tessarokx Network

A small library that make the work with OpenSSL easier.

Instructions:
	Use the CMake and add "find_package(OpenSSL REQUIRED) target_link_libraries(your_project_name PRIVATE OpenSSL::SSL OpenSSL::Crypto)"
	To make server, use Server.hpp
		To init, use Server::Init();
		To handle client, use thread and Server::HandleClient(client_ssl);
		To listen to income connection, use thread and Server::Listen(clients_vector, error_code, running);
		To send a client a message, use Server::Send(client_ssl, message);
	To connect to the server, use Client.hpp
		To init, use Client::Init();
		To recieve, use thread and Client::Recieve(buffer, buffer_size);
		To send, use Client::Send(message);

Browser JavaScript can connect to a TLS server using the optional `WebSocket.hpp`
header. It only adds the WebSocket text bridge; the core server API stays unchanged.

```cpp
#include "Server.hpp"
#include "WebSocket.hpp"

// Initialize TNetS with your TLS certificate, then accept a client:
int error = 0;
SSL *client = TNetS::Listen(error);
if (client && Web::Accept(client) == 0)
{
	std::string text;
	while (Web::ReceiveText(client, text) == 0)
	{
		// Pass `text` to Axiom and send its reply:
		Web::SendText(client, "Axiom response");
	}
}
if (client)
{
	SSL_shutdown(client);
	SSL_free(client);
}
```

Connect from the Axiom page with `new WebSocket("wss://your-domain.example:PORT")`.
The browser sends text messages; `ReceiveText` returns `0` for a message, `1`
when the client closes, and `-1` on a protocol or I/O error. Incoming messages
are limited to 1 MiB by default. Use `wss://` and a certificate trusted by the
browser when the website is served over HTTPS.
		
