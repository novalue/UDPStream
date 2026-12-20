#pragma once

// net::server: accepts clients over UDP and TCP (each client chooses one), runs the handshake and their sessions, and
// hands what they send to the application through a server_handler.
//
// Threads:
//   - the I/O thread (its own when IoThread, or the application's calling RunIo) receives every packet, answers HELLO
//     with a CHALLENGE, checks the cookie of AUTH, hands the packets of each session to the workers and ticks the
//     sessions;
//   - the workers (see worker_config) open (decrypt) the session packets, one session's in order and apart from its
//     handler calls, compute the handshake keys and call the handler. The calls for one client are
//     made one at a time and in order: OnAuthenticate, then OnConnected once accepted, OnMessage for each message, and
//     OnDisconnected last. Calls for different clients run in parallel.
// Accept, Reject, Disconnect and Send may be called from any thread, the handler's calls included.
//
// Clients are named by their ClientId, given in OnAuthenticate and never reused while the server runs (a slot index and
// a generation).
//
// When the application falls behind (QueueSize messages wait for one client), new AUDIO, VIDEO and RAW messages of that
// client are dropped and counted in Stats().MessagesDropped; COMMANDs are always kept.
//
//   struct my_handler : net::server_handler { ... };
//   my_handler handler;
//   net::server server(handler, identity, { .UdpAddress = net::endpoint::Ipv4(0, 0, 0, 0, 5000) });
//   if (!server.Start()) ...;

#include <cstdint>
#include <memory>
#include <span>

#include "network_crypto.h"
#include "network_endpoint.h"
#include "network_message.h"
#include "network_session.h"
#include "network_socket.h"
#include "network_worker.h"

namespace net {

class server;

struct auth_request {
	// Where the AUTH came from: the client's address, or the remote end of its TCP connection.
	endpoint Address;
	transport_type Transport = transport_type::UDP;
	// As the client sent them, decrypted. Valid during OnAuthenticate only.
	std::span<const uint8_t> Credentials;
};

// What the server reports, on its workers. The handler must not throw, and must not call Stop.
class server_handler {
public:
	// A client proved its address and its key. Call owner.Accept or owner.Reject, during this call or later from any
	// thread, within AuthTimeoutMs; past it the client is rejected with AUTH_TIMEOUT.
	virtual void OnAuthenticate(server& owner, uint32_t clientId, const auth_request& request) = 0;
	// The client was accepted: messages flow both ways.
	virtual void OnConnected(server& owner, uint32_t clientId) = 0;
	// A complete message: read it in place, or std::move it to keep it.
	virtual void OnMessage(server& owner, uint32_t clientId, message& received) = 0;
	// The last call for this client, after OnAuthenticate, whether it was accepted or not.
	virtual void OnDisconnected(server& owner, uint32_t clientId, close_reason reason) = 0;
	// UDP: the rate the path to the client takes moved by an eighth or more: see session_link::TargetRate. Only the newest
	// rate is told, after the messages that arrived with it; none after OnDisconnected.
	virtual void OnRateChanged(server& owner, uint32_t clientId, uint64_t bytesPerSecond) {
		(void)owner;
		(void)clientId;
		(void)bytesPerSecond;
	}
	// TCP: SendBulk refused, and the client's connection has since sent enough to take more. None after OnDisconnected.
	virtual void OnBulkReady(server& owner, uint32_t clientId) {
		(void)owner;
		(void)clientId;
	}

protected:
	~server_handler() = default;
};

struct server_config {
	session_config Session;
	io_config Io;
	worker_config Workers = { .Threads = 2 };
	// Where to listen; an address left invalid (Family NONE) disables its transport. At least one is needed. Port 0 lets
	// the system choose: see UdpAddress() and TcpAddress().
	endpoint UdpAddress;
	endpoint TcpAddress;
	// The server runs its own I/O thread. Otherwise the application calls RunIo from one thread.
	bool IoThread = true;
	// Sessions at once, those still authenticating included. ClientIds keep the bits left for the generation.
	uint32_t MaxSessions = 1024;
	// How often the sessions are ticked: resends, heartbeats, timeouts.
	uint32_t TickIntervalMs = 5;
	// The X25519 key and the cookie key change every period; a CHALLENGE of the previous period is still answered.
	uint32_t KeyPeriodMs = 30000;
	// An AUTH must come back within this time of its CHALLENGE, which tells the client: it asks for a new one after.
	uint32_t CookieLifetimeMs = 2000;
	// A TCP connection that has not authenticated within this time is closed.
	uint32_t TcpHandshakeTimeoutMs = 5000;
	// Bytes of message buffers, received datagrams included.
	size_t PoolMemoryLimit = size_t(256) << 20;
	// UDP datagrams of one session waiting for a worker to open them; more are dropped, as by a full socket buffer, and
	// counted in Stats().DatagramsDropped. TCP packets wait without a limit but the pool's.
	uint32_t ReceiveQueueSize = 2048;
	// Where the sessions' state machine reports its issues and warnings, programming errors that stop a session; none when
	// null. Must outlive the server.
	nv::log_sink* LogSink = nullptr;

	static constexpr uint32_t MaxSessionsLimit = 1u << 24;

	bool IsValid() const noexcept {
		return Session.IsValid() && Io.IsValid() && Workers.IsValid() && (UdpAddress.IsValid() || TcpAddress.IsValid())
			&& MaxSessions > 0 && MaxSessions <= MaxSessionsLimit && TickIntervalMs > 0 && CookieLifetimeMs > 0
			&& KeyPeriodMs > CookieLifetimeMs && TcpHandshakeTimeoutMs > 0 && PoolMemoryLimit >= MaxDatagramSize && ReceiveQueueSize > 0;
	}
};

struct server_stats {
	// Sessions in the table: authenticating, connected, or closed and not yet removed.
	uint32_t Sessions = 0;
	uint32_t TcpConnections = 0;
	// AUDIO, VIDEO and RAW messages dropped because the application fell behind.
	uint64_t MessagesDropped = 0;
	// AUTHs with a valid cookie whose key or credentials did not open: no handler call was made.
	uint64_t HandshakesFailed = 0;
	// UDP datagrams dropped because ReceiveQueueSize of their session were waiting: the workers fall behind.
	uint64_t DatagramsDropped = 0;
};

// One client's session.
struct session_stats {
	link_stats Link;
	uint64_t RttUs = 0;
	// RttUs is measured: before, it is the configured InitialRttMs.
	bool HasRtt = false;
};

namespace detail {
	struct server_state;
}

class server {
public:
	// The handler must outlive the server. The identity signs the period keys: clients pinning its public key know they
	// reach this server.
	server(server_handler& handler, const crypto::identity_key& identity, const server_config& config = {});
	// Calls Stop.
	~server();

	server(const server&) = delete;
	server& operator=(const server&) = delete;

	// Opens the sockets and starts the threads. False when the configuration is invalid, a socket could not be opened
	// (see LastError), or the server was started before.
	bool Start();
	// Tells every client the server is stopping, delivers the last handler calls (OnDisconnected included), then stops
	// the threads. Waits for the handler calls in progress. Not from a handler call; in manual I/O, not while RunIo runs.
	// The server cannot be started again.
	void Stop();

	// Decides an authentication. False when the client is unknown or not authenticating anymore.
	bool Accept(uint32_t clientId);
	bool Reject(uint32_t clientId, close_reason reason = close_reason::AUTH_REJECTED);
	// Closes the session, telling the client why. False when the client is unknown or closed already.
	bool Disconnect(uint32_t clientId, close_reason reason = close_reason::KICKED);
	// AUDIO, VIDEO or RAW sent unreliably; COMMAND reliable and in order with the other COMMANDs sent here. False when the
	// client is unknown or not connected, for another type, or as session_link::Send and SendReliable refuse it.
	// Not flushed (isFlushed false), the message waits to share a datagram with the next ones, until Flush, a datagram
	// full, or the next Tick. From a handler call for this client it always waits, and is sent when the call returns.
	bool Send(uint32_t clientId, data_type type, std::span<const uint8_t> data, bool isFlushed = true);
	// A COMMAND of low priority, for bulk data such as a file: see session_link::SendReliable. In order with the other bulk
	// ones; over UDP a COMMAND sent by Send after it may arrive first. Over TCP, false while the connection holds
	// BulkStreamQueueLimit bytes, and OnBulkReady follows once it can take more.
	bool SendBulk(uint32_t clientId, std::span<const uint8_t> data, bool isFlushed = true);
	// Sends the messages waiting for the client. False when the client is unknown or closed.
	bool Flush(uint32_t clientId);

	// Manual I/O (IoThread false): receives and handles packets for up to maxWaitMs, and ticks the sessions when due.
	// Call it often (at most TickIntervalMs apart) from one thread. Returns the number of socket events, 0 when the server
	// is not running or has its own I/O thread.
	uint32_t RunIo(uint32_t maxWaitMs);
	// Runs handler calls and handshakes on the calling thread: see work_scheduler::RunWork. Needed when Workers has
	// neither threads nor an executor.
	uint32_t RunWork(uint32_t maxItems, uint32_t maxWaitMs);

	// The addresses bound, once started; invalid for a transport not used.
	endpoint UdpAddress() const noexcept;
	endpoint TcpAddress() const noexcept;
	const crypto::public_key& IdentityKey() const noexcept;
	server_stats Stats() const noexcept;
	// False when the client is unknown or still authenticating.
	bool SessionStats(uint32_t clientId, session_stats& stats) const;
	// The system's error code of the socket that failed to open in Start.
	int LastError() const noexcept;

private:
	std::unique_ptr<detail::server_state> m_State;
};

} // namespace net
