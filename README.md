# Tessarokx Network

Tessarokx Network is a small C++ header-only wrapper that simplifies TLS client and server connections with OpenSSL.

## Requirements

- C++ compiler with C++17 support
- CMake 3.10 or newer
- OpenSSL development libraries
## CMake
Add OpenSSL and `TNet.hpp` to your project:
```cmake
find_package(OpenSSL REQUIRED)
add_executable(your_project_name main.cpp)
target_include_directories(your_project_name PRIVATE "${CMAKE_CURRENT_SOURCE_DIR}")
target_link_libraries(your_project_name PRIVATE OpenSSL::SSL OpenSSL::Crypto)
```
## Header
Include both client and server APIs from the same header:

``` cpp
#include "TNet.hpp"
```
The library uses TLS 1.2 or newer.
## TLS client
`Client::Init()` establishes a verified connection. It requires the server IP, port, and CA certificate file:
```cpp
#include "TNet.hpp"
int main()
{
    if (Client::Init("127.0.0.1", "4433", "ca.crt") != 0)
        return 1;
    if (Client::Send("Hello from the client") != 0)
    {
        Client::Shutdown();
        return 1;
    }
    char buffer[4096];
    const int received = Client::Receive(buffer, sizeof(buffer));
    if (received > 0)
        // buffer contains received bytes
    Client::Shutdown();
    return 0;
}
```
### Client API

| Method | Description |
| --- | --- |
| `Client::Init(ip, port, caFile)` | Creates and verifies a TLS connection. |
| `Client::Send(data)` | Sends a null-terminated string. |
| `Client::Receive(buffer, bufferSize)` | Reads bytes into a buffer and returns the byte count, `0` at close, or `-1` on error. |
| `Client::Shutdown()` | Frees the client connection and SSL context. |
Client return codes:
| `Init()` result | Meaning |
| --- | --- |
| `0` | Connected successfully. |
| `1` | Missing IP, port, or CA file. |
| `2` | SSL context could not be created. |
| `3` | TLS minimum-version configuration failed. |
| `4` | CA certificate could not be loaded. |
| `5` | Client BIO could not be created. |
| `6` | Connection host or SSL handle could not be configured. |
| `7` | Server hostname or IP verification configuration failed. |
| `8` | TLS connection failed. |
`Send()` returns `0` on success, `1` for an invalid connection or data pointer, and `2` when an SSL write fails.
## TLS server
`Server` provides TLS certificate loading, client acceptance, sending, and resource cleanup. By default, it looks for `server.crt` and `server.key`:
```cpp
#include <vector>
#include <openssl/ssl.h>
#include "TNet.hpp"
int main()
{
    if (Server::Init("4433", "server.crt", "server.key") != 0)
        return 1;
    std::vector<SSL *> clients;
    int error = 0;
    SSL *client = Server::Listen(error);
    if (client)
    {
        clients.push_back(client);
        Server::Send(client, "Hello from the server");
    }
    Server::Shutdown(clients);
    return 0;
}
```
### Server API

| Method | Description |
| --- | --- |
| `Server::Init(port, certificate, privateKey)` | Loads a PEM certificate/key pair and starts listening on the port. |
| `Server::Listen(error)` | Accepts a TLS client and returns its `SSL*`, or `nullptr` on failure. |
| `Server::Send(ssl, data)` | Sends a null-terminated string to a client. |
| `Server::Shutdown(clientConnections)` | Shuts down and frees all client connections, then frees the server resources. |

Keep the `SSL*` values returned by `Listen()` in a collection and pass that collection to `Shutdown()` for cleanup. `Listen()` sets `error` to `0` on success.
