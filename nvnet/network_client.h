#pragma once

// net::client: connects to a net::server over UDP or TCP (as configured), runs the handshake and the session, and hands
// what the server sends to the application through a client_handler.
//
// The server is known by its identity key, given in the configuration: the CHALLENGE must be signed by it, so no one can
// pose as the server. The credentials are sent encrypted, with keys only the client and that server know. A client not
// given the key may trust the first identity that answers (TrustAnyIdentity), and pin it from then on: the application
// reads it from ServerIdentity() and gives it next time.
//
// Threads: the I/O thread (the client's own when IoThread, or the application's calling RunIo) receives the packets,
// runs the handshake and ticks the session. The handler is called by Poll, on the thread calling it, in order:
// OnConnected, OnMessage for each message, OnDisconnected. Connect, Disconnect and Send may be called from any thread,
// the handler's calls included.
//
// When the session is lost (the server forgot it, stayed silent past IdleTimeoutMs, or the TCP connection dropped), the
// client reports OnDisconnected(reason, true) and authenticates again with the same credentials, with backoff, for up to
// ReconnectTimeoutMs: OnConnected follows with a new ClientId, or OnDisconnected(reason, false) when it gives up. COMMANDs
// not acknowledged by the lost session are lost with it.
//
// When the application falls behind (QueueSize calls wait in Poll), new AUDIO, VIDEO and RAW messages are dropped and
// counted in Stats().MessagesDropped; COMMANDs are always kept.
//
//   struct my_handler : net::client_handler { ... };
//   my_handler handler;
//   net::client client(handler, { .ServerAddress = address, .ServerIdentity = serverKey });
//   client.Connect(credentials);
//   while (running) { client.Poll(); ... }

#include <cstdint>
#include <memory>
#include <span>

#include "network_crypto.h"
#include "network_endpoint.h"
#include "network_message.h"
#include "network_session.h"
#include "network_socket.h"

namespace net {

class client;

// What the client reports, on the thread calling Poll. The handler must not throw, and must not destroy the client.
class client_handler {
public:
	// The server accepted the client: messages flow both ways.
	virtual void OnConnected(client& owner, uint32_t clientId) = 0;
	// A complete message: read it in place, or std::move it to keep it.
	virtual void OnMessage(client& owner, message& received) = 0;
	// The session ended, or the handshake failed. isReconnecting: the client authenticates again by itself and
	// OnConnected or OnDisconnected follows; otherwise this is the last call for this Connect.
	virtual void OnDisconnected(client& owner, close_reason reason, bool isReconnecting) = 0;
	// UDP: the rate the path to the server takes moved by an eighth or more: see session_link::TargetRate.
	virtual void OnRateChanged(client& owner, uint64_t bytesPerSecond) {
		(void)owner;
		(void)bytesPerSecond;
	}
	// TCP: SendBulk refused, and the connection has since sent enough to take more.
	virtual void OnBulkReady(client& owner) { (void)owner; }

protected:
	~client_handler() = default;
};

struct client_config {
	session_config Session;
	io_config Io;
	endpoint ServerAddress;
	// Required, unless TrustAnyIdentity: the public key of the server's identity, as server::IdentityKey() gives it.
	crypto::public_key ServerIdentity{};
	// Without ServerIdentity: the identity signing the first CHALLENGE is taken, and pinned for the client's lifetime. Whoever
	// answers first is trusted, an impostor included: for a first contact, whose key the application then keeps.
	bool TrustAnyIdentity = false;
	transport_type Transport = transport_type::UDP;
	// Where the UDP socket binds; left invalid, any address of the server's family and a port chosen by the system.
	endpoint LocalAddress;
	// The client runs its own I/O thread. Otherwise the application calls RunIo from one thread.
	bool IoThread = true;
	// How often the session is ticked: resends, heartbeats, timeouts.
	uint32_t TickIntervalMs = 5;
	// Over UDP, HELLO and AUTH are resent after this delay, doubling up to a second, until answered. An AUTH unanswered
	// for the server's cookie lifetime goes back to HELLO, within the same HandshakeTimeoutMs.
	uint32_t HandshakeResendMs = 250;
	// How long a lost session is tried again; 0 reports the loss as final.
	uint32_t ReconnectTimeoutMs = 30000;
	// Bytes of message buffers, received datagrams included.
	size_t PoolMemoryLimit = size_t(64) << 20;

	bool IsValid() const noexcept {
		bool hasIdentity = false;
		for (const uint8_t byte : ServerIdentity) hasIdentity |= byte != 0;
		const bool isLocalUsable = !LocalAddress.IsValid() || LocalAddress.Family == ServerAddress.Family;
		// UDP resends the AUTH before the attempt times out: only a repeated AUTH gets PENDING.
		return Session.IsValid() && Io.IsValid() && ServerAddress.IsValid() && ServerAddress.Port != 0 && (hasIdentity || TrustAnyIdentity)
			&& isLocalUsable && TickIntervalMs > 0 && HandshakeResendMs > 0 && HandshakeResendMs < Session.HandshakeTimeoutMs
			&& PoolMemoryLimit >= MaxDatagramSize;
	}
};

enum class client_state : uint8_t {
	DISCONNECTED,  // before Connect, and after the last OnDisconnected was queued
	CONNECTING,    // the handshake of Connect
	CONNECTED,
	RECONNECTING,  // the session was lost: authenticating again
};

struct client_stats {
	// Of the current session; zero while not connected.
	link_stats Link;
	uint64_t RttUs = 0;
	// RttUs is measured: before, it is the configured InitialRttMs.
	bool HasRtt = false;
	// AUDIO, VIDEO and RAW messages dropped because the application fell behind.
	uint64_t MessagesDropped = 0;
	// Sessions made again after a loss.
	uint32_t Reconnects = 0;
	// CHALLENGEs signed by another identity than the pinned one: another server answers at the address, or someone poses
	// as it. They are ignored, so the attempt ends UNREACHABLE unless the right server answers too.
	uint32_t IdentityMismatches = 0;
};

namespace detail {
	struct client_core;
}

class client {
public:
	// The handler must outlive the client.
	client(client_handler& handler, const client_config& config);
	// Tells the server the client leaves (LEAVING), without calling the handler, stops the I/O thread, and gives a TCP
	// connection up to LingerMs to send it. Not from a handler call; in manual I/O, not while RunIo runs.
	~client();

	client(const client&) = delete;
	client& operator=(const client&) = delete;

	// Starts the handshake; its outcome comes through Poll: OnConnected, or OnDisconnected when the server rejects the
	// client or cannot be reached (UNREACHABLE; see LastError when the socket itself failed). The credentials are kept for
	// the reconnections. False when the configuration is invalid, the credentials pass MaxCredentialsSize, or the client
	// is not DISCONNECTED.
	bool Connect(std::span<const uint8_t> credentials);
	// Tells the server the client leaves, and ends any handshake or reconnection: OnDisconnected(LEAVING, false) follows.
	// Nothing when DISCONNECTED.
	void Disconnect();
	// AUDIO, VIDEO or RAW sent unreliably; COMMAND reliable and in order with the other COMMANDs sent here. False when not
	// connected, for another type, or as session_link::Send and SendReliable refuse it.
	// Not flushed (isFlushed false), the message waits to share a datagram with the next ones, until Flush, a datagram
	// full, or the next tick. From a handler call it always waits, and is sent when Poll returns.
	bool Send(data_type type, std::span<const uint8_t> data, bool isFlushed = true);
	// A COMMAND of low priority, for bulk data such as a file: see session_link::SendReliable. In order with the other bulk
	// ones; over UDP a COMMAND sent by Send after it may arrive first. Over TCP, false while the connection holds
	// BulkStreamQueueLimit bytes, and OnBulkReady follows once it can take more.
	bool SendBulk(std::span<const uint8_t> data, bool isFlushed = true);
	// Sends the messages waiting. False when not connected.
	bool Flush();

	// Makes the handler calls waiting, up to maxCalls, on the calling thread; waits up to maxWaitMs for the first one.
	// Returns the number of calls made. From one thread at a time.
	uint32_t Poll(uint32_t maxCalls = UINT32_MAX, uint32_t maxWaitMs = 0);
	// Manual I/O (IoThread false): receives and handles packets for up to maxWaitMs, and ticks the session when due. Call
	// it often (at most TickIntervalMs apart) from one thread. Returns the number of socket events, 0 when the client has
	// its own I/O thread.
	uint32_t RunIo(uint32_t maxWaitMs);

	client_state State() const noexcept;
	// Of the current session, 0 when not connected.
	uint32_t ClientId() const noexcept;
	client_stats Stats() const noexcept;
	// The identity the client pins: ServerIdentity, or the one taken under TrustAnyIdentity; zero until then.
	crypto::public_key ServerIdentity() const noexcept;
	// The system's error code of the last socket that failed to open.
	int LastError() const noexcept;

private:
	std::unique_ptr<detail::client_core> m_State;
};

} // namespace net
