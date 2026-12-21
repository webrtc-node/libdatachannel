/**
 * Copyright (c) 2019 Paul-Louis Ageneau
 *
 * This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at https://mozilla.org/MPL/2.0/.
 */

#include "dtlstransport.hpp"
#include "dtlssrtptransport.hpp"
#include "icetransport.hpp"
#include "internals.hpp"
#include "threadpool.hpp"

#include <algorithm>
#include <chrono>
#include <condition_variable>
#include <cstring>
#include <exception>
#include <thread>
#include <utility>

#if !USE_GNUTLS
#ifdef _WIN32
#include <winsock2.h> // for timeval
#else
#include <sys/time.h> // for timeval
#endif
#endif

using namespace std::chrono;

namespace rtc::impl {

// Datagrams processed before the answers to them are sent
[[maybe_unused]] static const int MAX_INCOMING_BATCH = 32;

// A datagram that arrives alone is processed by the thread that received it, because waking a
// thread of the pool often takes longer than processing the datagram. With more to do, that thread
// goes on receiving and leaves the datagrams to the pool.
namespace {

struct DirectRecv {
	std::mutex mutex;
	std::condition_variable condition;
	DtlsTransport *next = nullptr;    // has the only datagram of the round
	DtlsTransport *current = nullptr; // is processing it
	std::thread::id thread;
};

DirectRecv &directRecvState() {
	static auto *state = new DirectRecv;
	return *state;
}

thread_local bool ReportsRounds = false; // this thread calls ReceiveRoundDone()
thread_local bool RoundIsBusy = false;   // this round received more than one datagram

} // namespace

void DtlsTransport::processRecv() {
	if (!ReportsRounds || RoundIsBusy) {
		enqueueRecv();
		return;
	}

	auto &direct = directRecvState();
	std::unique_lock lock(direct.mutex);
	auto *next = std::exchange(direct.next, nullptr);
	if (!next && mDirectRecvAllowed && mPendingRecvCount <= 0) {
		direct.next = this;
		return;
	}

	RoundIsBusy = true;
	if (next)
		next->enqueueRecv(); // locked, so it can't be stopped yet

	lock.unlock();
	if (next != this)
		enqueueRecv();
}

void DtlsTransport::ReceiveRoundDone() {
	ReportsRounds = true;
	RoundIsBusy = false;

	auto &direct = directRecvState();
	std::unique_lock lock(direct.mutex);
	if (!direct.next)
		return;

	direct.current = std::exchange(direct.next, nullptr);
	direct.thread = std::this_thread::get_id();
	auto *transport = direct.current;
	lock.unlock();

	// This holds no reference to the transport: releasing the last one would destroy the ICE agent
	// on its own thread. Instead, stopDirectRecv() waits.
	transport->directRecv();

	lock.lock();
	direct.current = nullptr;
	lock.unlock();
	direct.condition.notify_all();
}

void DtlsTransport::directRecv() {
	std::unique_lock lock(mRecvMutex, std::try_to_lock);
	if (lock)
		processIncoming();
	else
		enqueueRecv();
}

void DtlsTransport::stopDirectRecv() {
	auto &direct = directRecvState();
	std::unique_lock lock(direct.mutex);
	if (direct.next == this)
		direct.next = nullptr;

	if (direct.thread != std::this_thread::get_id())
		direct.condition.wait(lock, [&]() { return direct.current != this; });
}

void DtlsTransport::doRecv() {
	std::lock_guard lock(mRecvMutex);
	--mPendingRecvCount;
	processIncoming();
}

void DtlsTransport::enqueueRecv() {
	if (mPendingRecvCount > 0)
		return;

	++mPendingRecvCount;

	ThreadPool::Instance().enqueue([weak_this = weak_from_this()]() {
		if (auto locked = weak_this.lock())
			locked->doRecv();
	});
}

rtc::PeerConnection::TransportStats DtlsTransport::stats() const {
	rtc::PeerConnection::TransportStats result;
	result.packetsSent = mPacketsSent;
	result.bytesSent = mBytesSent;
	result.packetsReceived = mPacketsReceived;
	result.bytesReceived = mBytesReceived;
	return result;
}

#if USE_GNUTLS || USE_MBEDTLS
optional<rtc::PeerConnection::DtlsParameters> DtlsTransport::parameters() { return nullopt; }
#endif

void DtlsTransport::scheduleRecv(std::chrono::steady_clock::time_point time) {
	// The timer goes through enqueueRecv(), so the receive it triggers is counted like any other,
	// and only the most recently scheduled timer fires: each one replaces the previous ones.
	unsigned int generation = ++mRecvTimerGeneration;
	ThreadPool::Instance().schedule(time, [weak_this = weak_from_this(), generation]() {
		if (auto locked = weak_this.lock())
			if (locked->mRecvTimerGeneration == generation)
				locked->enqueueRecv();
	});
}

#if USE_GNUTLS

void DtlsTransport::Init() {
	gnutls_global_init(); // optional
}

void DtlsTransport::Cleanup() { gnutls_global_deinit(); }

DtlsTransport::DtlsTransport(shared_ptr<IceTransport> lower, certificate_ptr certificate,
                             optional<size_t> mtu,
                             CertificateFingerprint::Algorithm fingerprintAlgorithm,
                             verifier_callback verifierCallback, state_callback stateChangeCallback)
    : Transport(lower, std::move(stateChangeCallback)), mMtu(mtu), mCertificate(std::move(certificate)),
      mFingerprintAlgorithm(fingerprintAlgorithm), mVerifierCallback(std::move(verifierCallback)),
      mIsClient(lower->role() == Description::Role::Active),
      mIncomingQueue(RECV_QUEUE_LIMIT, message_size_func) {

	PLOG_DEBUG << "Initializing DTLS transport (GnuTLS)";

	if (!mCertificate)
		throw std::invalid_argument("DTLS certificate is null");

	gnutls_certificate_credentials_t creds = mCertificate->credentials();
	gnutls_certificate_set_verify_function(creds, CertificateCallback);

	unsigned int flags =
	    GNUTLS_DATAGRAM | GNUTLS_NONBLOCK | (mIsClient ? GNUTLS_CLIENT : GNUTLS_SERVER);
	gnutls::check(gnutls_init(&mSession, flags));

	try {
		// RFC 8261: SCTP performs segmentation and reassembly based on the path MTU.
		// Therefore, the DTLS layer MUST NOT use any compression algorithm.
		// See https://www.rfc-editor.org/rfc/rfc8261.html#section-5
		const char *priorities = "SECURE128:-VERS-SSL3.0:-ARCFOUR-128:-COMP-ALL:+COMP-NULL";
		const char *err_pos = NULL;
		gnutls::check(gnutls_priority_set_direct(mSession, priorities, &err_pos),
		              "Failed to set TLS priorities");

		// RFC 8827: The DTLS-SRTP protection profile SRTP_AES128_CM_HMAC_SHA1_80 MUST be supported
		// See https://www.rfc-editor.org/rfc/rfc8827.html#section-6.5
		gnutls::check(gnutls_srtp_set_profile(mSession, GNUTLS_SRTP_AES128_CM_HMAC_SHA1_80),
		              "Failed to set SRTP profile");

		gnutls::check(gnutls_credentials_set(mSession, GNUTLS_CRD_CERTIFICATE, creds));
		if (!mIsClient)
			gnutls_certificate_server_set_request(mSession, GNUTLS_CERT_REQUIRE);

		gnutls_dtls_set_timeouts(mSession,
		                         1000,   // 1s retransmission timeout recommended by RFC 6347
		                         30000); // 30s total timeout
		gnutls_handshake_set_timeout(mSession, 30000);

		gnutls_session_set_ptr(mSession, this);
		gnutls_transport_set_ptr(mSession, this);
		gnutls_transport_set_push_function(mSession, WriteCallback);
		gnutls_transport_set_pull_function(mSession, ReadCallback);
		gnutls_transport_set_pull_timeout_function(mSession, TimeoutCallback);

	} catch (...) {
		gnutls_deinit(mSession);
		throw;
	}

	// Set recommended medium-priority DSCP value for handshake
	// See https://www.rfc-editor.org/rfc/rfc8837.html#section-5
	mCurrentDscp = 10; // AF11: Assured Forwarding class 1, low drop probability
}

DtlsTransport::~DtlsTransport() {
	stop();

	PLOG_DEBUG << "Destroying DTLS transport";
	gnutls_deinit(mSession);
}

void DtlsTransport::start() {
	PLOG_DEBUG << "Starting DTLS transport";

	// Set the MTU
	size_t mtu = mMtu.value_or(DEFAULT_MTU) - 8 - 40; // UDP/IPv6
	gnutls_dtls_set_mtu(mSession, static_cast<unsigned int>(mtu));
	PLOG_VERBOSE << "DTLS MTU set to " << mtu;

	registerIncoming();
	changeState(State::Connecting);

	enqueueRecv(); // to initiate the handshake
}

void DtlsTransport::stop() {
	PLOG_DEBUG << "Stopping DTLS transport";
	unregisterIncoming();
	stopDirectRecv();
	mIncomingQueue.stop();
	enqueueRecv();
}

bool DtlsTransport::send(message_ptr message) {
	if (!message || state() != State::Connected)
		return false;

	PLOG_VERBOSE << "Send size=" << message->size();

	ssize_t ret;
	do {
		std::lock_guard lock(mSendMutex);
		mCurrentDscp = message->dscp;
		ret = gnutls_record_send(mSession, message->data(), message->size());
	} while (ret == GNUTLS_E_INTERRUPTED || ret == GNUTLS_E_AGAIN);

	if (ret == GNUTLS_E_LARGE_PACKET)
		return false;

	if (!gnutls::check(ret))
		return false;

	return mOutgoingResult;
}

void DtlsTransport::incoming(message_ptr message) {
	if (!message) {
		mIncomingQueue.stop();
		return;
	}

	PLOG_VERBOSE << "Incoming size=" << message->size();
	mPacketsReceived.fetch_add(1, std::memory_order_relaxed);
	mBytesReceived.fetch_add(message->size(), std::memory_order_relaxed);
	if (mIncomingQueue.tryPush(std::move(message))) {
		processRecv();
	} else {
		PLOG_VERBOSE << "DTLS incoming queue is full, dropping";
	}
}

bool DtlsTransport::outgoing(message_ptr message) {
	message->dscp = mCurrentDscp;

	const size_t size = message->size();
	bool result = Transport::outgoing(std::move(message));
	if (result) {
		mPacketsSent.fetch_add(1, std::memory_order_relaxed);
		mBytesSent.fetch_add(size, std::memory_order_relaxed);
	}
	mOutgoingResult = result;
	return result;
}

bool DtlsTransport::demuxMessage(message_ptr) {
	// Dummy
	return false;
}

void DtlsTransport::postHandshake() {
	// Dummy
}

void DtlsTransport::processIncoming() {
	// Requires mRecvMutex to be locked
	if (state() != State::Connecting && state() != State::Connected)
		return;

	try {
		const size_t bufferSize = 4096;
		char buffer[bufferSize];

		// Handle handshake if connecting
		if (state() == State::Connecting) {
			int ret;
			do {
				ret = gnutls_handshake(mSession);

				if (ret == GNUTLS_E_AGAIN) {
					// Schedule next call on timeout and return. GnuTLS reports 0 while no flight is
					// awaiting retransmission, as when waiting for the peer's first one, so wait at
					// least 10 ms instead of calling again immediately.
					auto timeout = std::max(milliseconds(gnutls_dtls_get_timeout(mSession)), 10ms);
					scheduleRecv(std::chrono::steady_clock::now() + timeout);
					return;
				}

				if (ret == GNUTLS_E_LARGE_PACKET) {
					throw std::runtime_error("MTU is too low");
				}

			} while (!gnutls::check(ret, "Handshake failed")); // Re-call on non-fatal error

			// RFC 8261: DTLS MUST support sending messages larger than the current path MTU
			// See https://www.rfc-editor.org/rfc/rfc8261.html#section-5
			gnutls_dtls_set_mtu(mSession, bufferSize + 1);

			PLOG_INFO << "DTLS handshake finished";
			changeState(State::Connected);
			postHandshake();
		}

		if (state() == State::Connected) {
			while (true) {
				ssize_t ret = gnutls_record_recv(mSession, buffer, bufferSize);

				if (ret == GNUTLS_E_AGAIN) {
					return;
				}

				// RFC 8827: Implementations MUST NOT implement DTLS renegotiation and MUST reject
				// it with a "no_renegotiation" alert if offered. See
				// https://www.rfc-editor.org/rfc/rfc8827.html#section-6.5
				if (ret == GNUTLS_E_REHANDSHAKE) {
					do {
						std::lock_guard lock(mSendMutex);
						ret = gnutls_alert_send(mSession, GNUTLS_AL_WARNING,
						                        GNUTLS_A_NO_RENEGOTIATION);
					} while (ret == GNUTLS_E_INTERRUPTED || ret == GNUTLS_E_AGAIN);
					continue;
				}

				// Consider premature termination as remote closing
				if (ret == GNUTLS_E_PREMATURE_TERMINATION) {
					PLOG_DEBUG << "DTLS connection terminated";
					break;
				}

				if (gnutls::check(ret)) {
					if (ret == 0) {
						// Closed
						PLOG_DEBUG << "DTLS connection cleanly closed";
						break;
					}
					auto *b = reinterpret_cast<byte *>(buffer);
					recv(make_message(b, b + ret));
				}
			}
		}
	} catch (const std::exception &e) {
		PLOG_ERROR << "DTLS recv: " << e.what();
	}

	gnutls_bye(mSession, GNUTLS_SHUT_WR);

	if (state() == State::Connected) {
		PLOG_INFO << "DTLS closed";
		changeState(State::Disconnected);
		recv(nullptr);
	} else {
		PLOG_ERROR << "DTLS handshake failed";
		changeState(State::Failed);
	}
}

int DtlsTransport::CertificateCallback(gnutls_session_t session) {
	DtlsTransport *t = static_cast<DtlsTransport *>(gnutls_session_get_ptr(session));
	try {
		if (gnutls_certificate_type_get(session) != GNUTLS_CRT_X509) {
			return GNUTLS_E_CERTIFICATE_ERROR;
		}

		unsigned int count = 0;
		const gnutls_datum_t *array = gnutls_certificate_get_peers(session, &count);
		if (!array || count == 0) {
			return GNUTLS_E_CERTIFICATE_ERROR;
		}

		gnutls_x509_crt_t crt;
		gnutls::check(gnutls_x509_crt_init(&crt));
		int ret = gnutls_x509_crt_import(crt, &array[0], GNUTLS_X509_FMT_DER);
		if (ret != GNUTLS_E_SUCCESS) {
			gnutls_x509_crt_deinit(crt);
			return GNUTLS_E_CERTIFICATE_ERROR;
		}

		string fingerprint = make_fingerprint(crt, t->mFingerprintAlgorithm);
		gnutls_x509_crt_deinit(crt);

		bool success = t->mVerifierCallback(fingerprint);
		return success ? GNUTLS_E_SUCCESS : GNUTLS_E_CERTIFICATE_ERROR;

	} catch (const std::exception &e) {
		PLOG_WARNING << e.what();
		return GNUTLS_E_CERTIFICATE_ERROR;
	}
}

ssize_t DtlsTransport::WriteCallback(gnutls_transport_ptr_t ptr, const void *data, size_t len) {
	DtlsTransport *t = static_cast<DtlsTransport *>(ptr);
	try {
		if (len > 0) {
			auto b = reinterpret_cast<const byte *>(data);
			t->outgoing(make_message(b, b + len));
		}
		gnutls_transport_set_errno(t->mSession, 0);
		return ssize_t(len);

	} catch (const std::exception &e) {
		PLOG_WARNING << e.what();
		gnutls_transport_set_errno(t->mSession, ECONNRESET);
		return -1;
	}
}

ssize_t DtlsTransport::ReadCallback(gnutls_transport_ptr_t ptr, void *data, size_t maxlen) {
	DtlsTransport *t = static_cast<DtlsTransport *>(ptr);
	try {
		while (t->mIncomingQueue.running()) {
			auto next = t->mIncomingQueue.pop();
			if (!next) {
				gnutls_transport_set_errno(t->mSession, EAGAIN);
				return -1;
			}

			message_ptr message = std::move(*next);
			if (t->demuxMessage(message))
				continue;

			ssize_t len = std::min(maxlen, message->size());
			std::memcpy(data, message->data(), len);
			gnutls_transport_set_errno(t->mSession, 0);
			return len;
		}

		// Closed
		gnutls_transport_set_errno(t->mSession, 0);
		return 0;

	} catch (const std::exception &e) {
		PLOG_WARNING << e.what();
		gnutls_transport_set_errno(t->mSession, ECONNRESET);
		return -1;
	}
}

int DtlsTransport::TimeoutCallback(gnutls_transport_ptr_t ptr, unsigned int /* ms */) {
	DtlsTransport *t = static_cast<DtlsTransport *>(ptr);
	try {
		return !t->mIncomingQueue.empty() ? 1 : 0;

	} catch (const std::exception &e) {
		PLOG_WARNING << e.what();
		return 1;
	}
}

#elif USE_MBEDTLS

const mbedtls_ssl_srtp_profile srtpSupportedProtectionProfiles[] = {
    MBEDTLS_TLS_SRTP_AES128_CM_HMAC_SHA1_80,
    MBEDTLS_TLS_SRTP_UNSET,
};

DtlsTransport::DtlsTransport(shared_ptr<IceTransport> lower, certificate_ptr certificate,
                             optional<size_t> mtu,
                             CertificateFingerprint::Algorithm fingerprintAlgorithm,
                             verifier_callback verifierCallback, state_callback stateChangeCallback)
    : Transport(lower, std::move(stateChangeCallback)), mMtu(mtu), mCertificate(std::move(certificate)),
      mFingerprintAlgorithm(fingerprintAlgorithm), mVerifierCallback(std::move(verifierCallback)),
      mIsClient(lower->role() == Description::Role::Active),
      mIncomingQueue(RECV_QUEUE_LIMIT, message_size_func) {

	PLOG_DEBUG << "Initializing DTLS transport (MbedTLS)";

	if (!mCertificate)
		throw std::invalid_argument("DTLS certificate is null");

	mbedtls_ssl_init(&mSsl);
	mbedtls_ssl_config_init(&mConf);

	try {
		mbedtls::check(mbedtls_ssl_config_defaults(
		                   &mConf, mIsClient ? MBEDTLS_SSL_IS_CLIENT : MBEDTLS_SSL_IS_SERVER,
		                   MBEDTLS_SSL_TRANSPORT_DATAGRAM, MBEDTLS_SSL_PRESET_DEFAULT));

		mbedtls_ssl_conf_max_tls_version(&mConf, MBEDTLS_SSL_VERSION_TLS1_2);
		mbedtls_ssl_conf_authmode(&mConf, MBEDTLS_SSL_VERIFY_OPTIONAL);
		mbedtls_ssl_conf_verify(&mConf, DtlsTransport::CertificateCallback, this);
#if MBEDTLS_VERSION_MAJOR < 4
		mbedtls_ssl_conf_rng(&mConf, mbedtls::random_func, nullptr);
#endif

		auto [crt, pk] = mCertificate->credentials();
		mbedtls::check(mbedtls_ssl_conf_own_cert(&mConf, crt.get(), pk.get()));

		mbedtls_ssl_conf_dtls_cookies(&mConf, NULL, NULL, NULL);
		mbedtls_ssl_conf_dtls_srtp_protection_profiles(&mConf, srtpSupportedProtectionProfiles);

		mbedtls::check(mbedtls_ssl_setup(&mSsl, &mConf));

		mbedtls_ssl_set_export_keys_cb(&mSsl, DtlsTransport::ExportKeysCallback, this);
		mbedtls_ssl_set_bio(&mSsl, this, WriteCallback, ReadCallback, NULL);
		mbedtls_ssl_set_timer_cb(&mSsl, this, SetTimerCallback, GetTimerCallback);

	} catch (...) {
		mbedtls_ssl_free(&mSsl);
		mbedtls_ssl_config_free(&mConf);
		throw;
	}

	// Set recommended medium-priority DSCP value for handshake
	// See https://www.rfc-editor.org/rfc/rfc8837.html#section-5
	mCurrentDscp = 10; // AF11: Assured Forwarding class 1, low drop probability
}

DtlsTransport::~DtlsTransport() {
	stop();

	PLOG_DEBUG << "Destroying DTLS transport";
	mbedtls_ssl_free(&mSsl);
	mbedtls_ssl_config_free(&mConf);
}

void DtlsTransport::Init() {
	// Nothing to do
}

void DtlsTransport::Cleanup() {
	// Nothing to do
}

void DtlsTransport::start() {
	PLOG_DEBUG << "Starting DTLS transport";

	// Set the MTU
	{
		std::lock_guard lock(mSslMutex);
		size_t mtu = mMtu.value_or(DEFAULT_MTU) - 8 - 40; // UDP/IPv6
		mbedtls_ssl_set_mtu(&mSsl, static_cast<unsigned int>(mtu));
		PLOG_VERBOSE << "DTLS MTU set to " << mtu;
	}

	registerIncoming();
	changeState(State::Connecting);

	enqueueRecv(); // to initiate the handshake
}

void DtlsTransport::stop() {
	PLOG_DEBUG << "Stopping DTLS transport";
	unregisterIncoming();
	stopDirectRecv();
	mIncomingQueue.stop();
	enqueueRecv();
}

bool DtlsTransport::send(message_ptr message) {
	if (!message || state() != State::Connected)
		return false;

	PLOG_VERBOSE << "Send size=" << message->size();

	int ret;
	do {
		std::lock_guard lock(mSslMutex);
		if (message->size() > size_t(mbedtls_ssl_get_max_out_record_payload(&mSsl)))
			return false;

		mCurrentDscp = message->dscp;
		ret = mbedtls_ssl_write(&mSsl, reinterpret_cast<const unsigned char *>(message->data()),
		                        message->size());
	} while (!mbedtls::check(ret));

	return mOutgoingResult;
}

void DtlsTransport::incoming(message_ptr message) {
	if (!message) {
		mIncomingQueue.stop();
		return;
	}

	PLOG_VERBOSE << "Incoming size=" << message->size();
	mPacketsReceived.fetch_add(1, std::memory_order_relaxed);
	mBytesReceived.fetch_add(message->size(), std::memory_order_relaxed);
	if (mIncomingQueue.tryPush(std::move(message))) {
		processRecv();
	} else {
		PLOG_VERBOSE << "DTLS incoming queue is full, dropping";
	}
}

bool DtlsTransport::outgoing(message_ptr message) {
	message->dscp = mCurrentDscp;

	const size_t size = message->size();
	bool result = Transport::outgoing(std::move(message));
	if (result) {
		mPacketsSent.fetch_add(1, std::memory_order_relaxed);
		mBytesSent.fetch_add(size, std::memory_order_relaxed);
	}
	mOutgoingResult = result;
	return result;
}

bool DtlsTransport::demuxMessage(message_ptr) {
	// Dummy
	return false;
}

void DtlsTransport::postHandshake() {
	// Dummy
}

void DtlsTransport::processIncoming() {
	// Requires mRecvMutex to be locked
	if (state() != State::Connecting && state() != State::Connected)
		return;

	try {
		const size_t bufferSize = 4096;
		char buffer[bufferSize];

		// Handle handshake if connecting
		if (state() == State::Connecting) {
			while (true) {
				int ret;
				{
					std::lock_guard lock(mSslMutex);
					ret = mbedtls_ssl_handshake(&mSsl);
				}

				if (ret == MBEDTLS_ERR_SSL_WANT_READ) {
					auto timeout = mFinMs != 0 ? mTimerSetAt + milliseconds(mFinMs)
					                           : std::chrono::steady_clock::now() + milliseconds(MBEDTLS_SSL_DTLS_TIMEOUT_DFL_MIN);
					scheduleRecv(timeout);
					return;
				}

				if (mbedtls::check(ret, "Handshake failed")) {
					// RFC 8261: DTLS MUST support sending messages larger than the current path MTU
					// See https://www.rfc-editor.org/rfc/rfc8261.html#section-5
					{
						std::lock_guard lock(mSslMutex);
						mbedtls_ssl_set_mtu(&mSsl, static_cast<unsigned int>(bufferSize + 1));
					}

					PLOG_INFO << "DTLS handshake finished";
					changeState(State::Connected);
					postHandshake();
					break;
				}
			}
		}

		if (state() == State::Connected) {
			while (true) {
				int ret;
				{
					std::lock_guard lock(mSslMutex);
					ret = mbedtls_ssl_read(&mSsl, reinterpret_cast<unsigned char *>(buffer),
					                       bufferSize);
				}

				if (ret == MBEDTLS_ERR_SSL_WANT_READ) {
					return;
				}

				if (ret == MBEDTLS_ERR_SSL_PEER_CLOSE_NOTIFY) {
					PLOG_DEBUG << "DTLS connection cleanly closed";
					break;
				}

				if (mbedtls::check(ret)) {
					if (ret == 0) {
						PLOG_DEBUG << "DTLS connection terminated";
						break;
					}
					auto *b = reinterpret_cast<byte *>(buffer);
					recv(make_message(b, b + ret));
				}
			}
		}
	} catch (const std::exception &e) {
		PLOG_ERROR << "DTLS recv: " << e.what();
	}

	if (state() == State::Connected) {
		PLOG_INFO << "DTLS closed";
		changeState(State::Disconnected);
		recv(nullptr);
	} else {
		PLOG_ERROR << "DTLS handshake failed";
		changeState(State::Failed);
	}
}

int DtlsTransport::CertificateCallback(void *ctx, mbedtls_x509_crt *crt, int /*depth*/,
                                       uint32_t *flags) {
	auto this_ = static_cast<DtlsTransport *>(ctx);
	string fingerprint = make_fingerprint(crt, this_->mFingerprintAlgorithm);
	std::transform(fingerprint.begin(), fingerprint.end(), fingerprint.begin(),
	               [](char c) { return char(std::toupper(c)); });

	if (!this_->mVerifierCallback(fingerprint)) {
		if (flags) *flags |= MBEDTLS_X509_BADCERT_NOT_TRUSTED;
		return MBEDTLS_ERR_X509_CERT_VERIFY_FAILED;
	}

	return 0;
}

void DtlsTransport::ExportKeysCallback(void *ctx, mbedtls_ssl_key_export_type /*type*/,
                                       const unsigned char *secret, size_t secret_len,
                                       const unsigned char client_random[32],
                                       const unsigned char server_random[32],
                                       mbedtls_tls_prf_types tls_prf_type) {
	auto dtlsTransport = static_cast<DtlsTransport *>(ctx);
	std::memcpy(dtlsTransport->mMasterSecret, secret, secret_len);
	std::memcpy(dtlsTransport->mRandBytes, client_random, 32);
	std::memcpy(dtlsTransport->mRandBytes + 32, server_random, 32);
	dtlsTransport->mTlsProfile = tls_prf_type;
}

int DtlsTransport::WriteCallback(void *ctx, const unsigned char *buf, size_t len) {
	auto *t = static_cast<DtlsTransport *>(ctx);
	try {
		if (len > 0) {
			auto b = reinterpret_cast<const byte *>(buf);
			t->outgoing(make_message(b, b + len));
		}
		return int(len);

	} catch (const std::exception &e) {
		PLOG_WARNING << e.what();
		return MBEDTLS_ERR_SSL_INTERNAL_ERROR;
	}
}

int DtlsTransport::ReadCallback(void *ctx, unsigned char *buf, size_t len) {
	auto *t = static_cast<DtlsTransport *>(ctx);
	try {
		while (t->mIncomingQueue.running()) {
			auto next = t->mIncomingQueue.pop();
			if (!next) {
				return MBEDTLS_ERR_SSL_WANT_READ;
			}

			message_ptr message = std::move(*next);
			if (t->demuxMessage(message))
				continue;

			auto bufMin = std::min(len, size_t(message->size()));
			std::memcpy(buf, message->data(), bufMin);
			return int(bufMin);
		}

		// Closed
		return 0;

	} catch (const std::exception &e) {
		PLOG_WARNING << e.what();
		return MBEDTLS_ERR_SSL_INTERNAL_ERROR;
		;
	}
}

void DtlsTransport::SetTimerCallback(void *ctx, uint32_t int_ms, uint32_t fin_ms) {
	auto dtlsTransport = static_cast<DtlsTransport *>(ctx);
	dtlsTransport->mIntMs = int_ms;
	dtlsTransport->mFinMs = fin_ms;

	if (fin_ms != 0) {
		dtlsTransport->mTimerSetAt = std::chrono::steady_clock::now();
	}
}

int DtlsTransport::GetTimerCallback(void *ctx) {
	auto dtlsTransport = static_cast<DtlsTransport *>(ctx);
	auto now = std::chrono::steady_clock::now();

	if (dtlsTransport->mFinMs == 0) {
		return -1;
	} else if (now >= dtlsTransport->mTimerSetAt + milliseconds(dtlsTransport->mFinMs)) {
		return 2;
	} else if (now >= dtlsTransport->mTimerSetAt + milliseconds(dtlsTransport->mIntMs)) {
		return 1;
	} else {
		return 0;
	}
}

#else // OPENSSL

BIO_METHOD *DtlsTransport::BioMethods = nullptr;
SSL_CTX *DtlsTransport::Context = nullptr;
int DtlsTransport::TransportExIndex = -1;
std::mutex DtlsTransport::GlobalMutex;

void DtlsTransport::Init() {
	std::lock_guard lock(GlobalMutex);

	openssl::init();

	if (!BioMethods) {
		BioMethods = BIO_meth_new(BIO_TYPE_BIO, "DTLS writer");
		if (!BioMethods)
			throw std::runtime_error("Failed to create BIO methods for DTLS writer");
		BIO_meth_set_create(BioMethods, BioMethodNew);
		BIO_meth_set_destroy(BioMethods, BioMethodFree);
		BIO_meth_set_write(BioMethods, BioMethodWrite);
		BIO_meth_set_ctrl(BioMethods, BioMethodCtrl);
	}
	if (TransportExIndex < 0) {
		TransportExIndex = SSL_get_ex_new_index(0, nullptr, nullptr, nullptr, nullptr);
	}
}

void DtlsTransport::Cleanup() {
	// Nothing to do
}

SSL_CTX *DtlsTransport::SharedContext() {
	std::lock_guard lock(GlobalMutex);
	if (!Context)
		Context = CreateContext();

	return Context;
}

SSL_CTX *DtlsTransport::CreateContext() {
	unique_ptr<SSL_CTX, decltype(&SSL_CTX_free)> ctx(SSL_CTX_new(DTLS_method()), SSL_CTX_free);
	if (!ctx)
		throw std::runtime_error("Failed to create SSL context");

	// RFC 8261: SCTP performs segmentation and reassembly based on the path MTU.
	// Therefore, the DTLS layer MUST NOT use any compression algorithm.
	// See https://www.rfc-editor.org/rfc/rfc8261.html#section-5
	// RFC 8827: Implementations MUST NOT implement DTLS renegotiation
	// See https://www.rfc-editor.org/rfc/rfc8827.html#section-6.5
	SSL_CTX_set_options(ctx.get(), SSL_OP_NO_SSLv3 | SSL_OP_NO_COMPRESSION | SSL_OP_NO_QUERY_MTU |
	                                   SSL_OP_NO_RENEGOTIATION);

	// The context is shared, but every connection must verify its peer, so never resume a session
	SSL_CTX_set_options(ctx.get(), SSL_OP_NO_TICKET);
	SSL_CTX_set_session_cache_mode(ctx.get(), SSL_SESS_CACHE_OFF);

	SSL_CTX_set_min_proto_version(ctx.get(), DTLS1_VERSION);
	SSL_CTX_set_read_ahead(ctx.get(), 1);
	SSL_CTX_set_quiet_shutdown(ctx.get(), 0); // send the close_notify alert
	SSL_CTX_set_info_callback(ctx.get(), InfoCallback);

	SSL_CTX_set_verify(ctx.get(), SSL_VERIFY_PEER | SSL_VERIFY_FAIL_IF_NO_PEER_CERT,
	                   CertificateCallback);
	SSL_CTX_set_verify_depth(ctx.get(), 1);

	openssl::check(
	    SSL_CTX_set_cipher_list(ctx.get(), "ALL:!SHA256:!SHA384:!aPSK:!ECDSA+SHA1:!ADH:!LOW:!EXP:!"
	                                       "MD5:!3DES:!SSLv3:!TLSv1"),
	    "Failed to set SSL priorities");

#if OPENSSL_VERSION_NUMBER >= 0x30000000
	openssl::check(SSL_CTX_set1_groups_list(ctx.get(), "P-256"), "Failed to set SSL groups");
#else
	auto ecdh = unique_ptr<EC_KEY, decltype(&EC_KEY_free)>(
	    EC_KEY_new_by_curve_name(NID_X9_62_prime256v1), EC_KEY_free);
	SSL_CTX_set_tmp_ecdh(ctx.get(), ecdh.get());
#endif

	return ctx.release();
}

DtlsTransport::DtlsTransport(shared_ptr<IceTransport> lower, certificate_ptr certificate,
                             optional<size_t> mtu,
                             CertificateFingerprint::Algorithm fingerprintAlgorithm,
                             verifier_callback verifierCallback, state_callback stateChangeCallback)
    : Transport(lower, std::move(stateChangeCallback)), mMtu(mtu), mCertificate(std::move(certificate)),
      mFingerprintAlgorithm(fingerprintAlgorithm), mVerifierCallback(std::move(verifierCallback)),
      mIsClient(lower->role() == Description::Role::Active),
      mIncomingQueue(RECV_QUEUE_LIMIT, message_size_func) {

	PLOG_DEBUG << "Initializing DTLS transport (OpenSSL)";

	if (!mCertificate)
		throw std::invalid_argument("DTLS certificate is null");

	try {
		// The certificate belongs to the connection, the rest is the same for all of them
		mSsl = SSL_new(SharedContext());
		if (!mSsl)
			throw std::runtime_error("Failed to create SSL instance");

		SSL_set_ex_data(mSsl, TransportExIndex, this);

		auto [x509, pkey] = mCertificate->credentials();
		SSL_use_certificate(mSsl, x509);
		SSL_use_PrivateKey(mSsl, pkey);
		openssl::check(SSL_check_private_key(mSsl), "SSL local private key check failed");

		// OpenSSL sizes its write buffers for the largest record, 16 KB by default, although a record
		// never exceeds a datagram here
		size_t maxFragment = std::clamp(mMtu.value_or(DEFAULT_MTU), size_t(4096),
		                                size_t(SSL3_RT_MAX_PLAIN_LENGTH));
		SSL_set_max_send_fragment(mSsl, long(maxFragment));

		DTLS_set_timer_cb(mSsl, TimerCallback);

		if (mIsClient)
			SSL_set_connect_state(mSsl);
		else
			SSL_set_accept_state(mSsl);

		mInBio = BIO_new(BIO_s_mem());
		mOutBio = BIO_new(BioMethods);
		if (!mInBio || !mOutBio)
			throw std::runtime_error("Failed to create BIO");

		BIO_set_mem_eof_return(mInBio, BIO_EOF);
		BIO_set_data(mOutBio, this);
		SSL_set_bio(mSsl, mInBio, mOutBio);

		// RFC 8827: The DTLS-SRTP protection profile SRTP_AES128_CM_HMAC_SHA1_80 MUST be supported
		// See https://www.rfc-editor.org/rfc/rfc8827.html#section-6.5
		// Warning: SSL_set_tlsext_use_srtp() returns 0 on success and 1 on error
#if RTC_ENABLE_MEDIA
		// Try to use GCM suite
		if (!DtlsSrtpTransport::IsGcmSupported() ||
		    SSL_set_tlsext_use_srtp(
		        mSsl, "SRTP_AEAD_AES_256_GCM:SRTP_AEAD_AES_128_GCM:SRTP_AES128_CM_SHA1_80")) {
			PLOG_WARNING << "AES-GCM for SRTP is not supported, falling back to default profile";
			if (SSL_set_tlsext_use_srtp(mSsl, "SRTP_AES128_CM_SHA1_80"))
				throw std::runtime_error("Failed to set SRTP profile: " +
				                         openssl::error_string(ERR_get_error()));
		}
#else
		if (SSL_set_tlsext_use_srtp(mSsl, "SRTP_AES128_CM_SHA1_80"))
			throw std::runtime_error("Failed to set SRTP profile: " +
			                         openssl::error_string(ERR_get_error()));
#endif
	} catch (...) {
		if (mSsl)
			SSL_free(mSsl);
		throw;
	}

	// Set recommended medium-priority DSCP value for handshake
	// See https://www.rfc-editor.org/rfc/rfc8837.html#section-5
	mCurrentDscp = 10; // AF11: Assured Forwarding class 1, low drop probability
}

DtlsTransport::~DtlsTransport() {
	stop();

	// The task which stop() enqueues can't run anymore, so if it didn't run in time, the peer has not
	// been told yet that the connection is closed.
	if (state() == State::Connected) {
		std::lock_guard lock(mSslMutex);
		SSL_shutdown(mSsl);
	}

	PLOG_DEBUG << "Destroying DTLS transport";
	SSL_free(mSsl);
}

void DtlsTransport::start() {
	PLOG_DEBUG << "Starting DTLS transport";

	// Set the MTU
	{
		std::lock_guard lock(mSslMutex);
		size_t mtu = mMtu.value_or(DEFAULT_MTU) - 8 - 40; // UDP/IPv6
		SSL_set_mtu(mSsl, static_cast<unsigned int>(mtu));
		PLOG_VERBOSE << "DTLS MTU set to " << mtu;
	}

	changeState(State::Connecting);

	// Initiate the handshake
	int ret, err;
	{
		std::lock_guard lock(mSslMutex);
		ret = SSL_do_handshake(mSsl);
		err = SSL_get_error(mSsl, ret);
	}
	openssl::check_error(err, "Handshake failed", mSsl);

	// Only now, as this passes on the datagrams that arrived early. A thread pool thread that
	// processes them would compete for mSslMutex with this one, see below.
	registerIncoming();

	// start() can run on the libjuice poll thread via the ICE state-change
	// callback, while juice still holds its registry mutex. Calling
	// handleTimeout() inline then waits on mSslMutex, which a thread pool
	// recv thread may hold while blocked in juice_send (conn_lock) on the
	// TURN relay path, forming an ABBA deadlock. Defer the initial timeout
	// handling to the thread pool, as the other TLS backends do.
	enqueueRecv(); // to initiate the handshake
}

void DtlsTransport::stop() {
	PLOG_DEBUG << "Stopping DTLS transport";
	unregisterIncoming();
	stopDirectRecv();
	mIncomingQueue.stop();
	enqueueRecv();
}

optional<rtc::PeerConnection::DtlsParameters> DtlsTransport::parameters() {
	if (state() != State::Connected)
		return nullopt;

	std::lock_guard lock(mSslMutex);
	rtc::PeerConnection::DtlsParameters result;
	result.isClient = mIsClient;
	result.version = uint16_t(SSL_version(mSsl));
	if (const SSL_CIPHER *cipher = SSL_get_current_cipher(mSsl))
		if (const char *name = SSL_CIPHER_standard_name(cipher))
			result.cipher = name;

	unique_ptr<X509, decltype(&X509_free)> crt(SSL_get_peer_certificate(mSsl), X509_free);
	const int size = crt ? i2d_X509(crt.get(), nullptr) : 0;
	if (size > 0) {
		result.remoteCertificate.resize(size_t(size));
		auto *data = reinterpret_cast<unsigned char *>(result.remoteCertificate.data());
		i2d_X509(crt.get(), &data);
	}
	return result;
}

bool DtlsTransport::send(message_ptr message) {
	return message && sendDatagram(message->data(), message->size(), message->dscp);
}

bool DtlsTransport::sendDatagram(const byte *data, size_t size, unsigned int dscp) {
	if (state() != State::Connected)
		return false;

	PLOG_VERBOSE << "Send size=" << size;

	int ret, err;
	{
		std::lock_guard lock(mSslMutex);
		mCurrentDscp = dscp;
		ret = SSL_write(mSsl, data, int(size));
		err = SSL_get_error(mSsl, ret);
	}

	if (!openssl::check_error(err))
		return false;

	return mOutgoingResult;
}

void DtlsTransport::incoming(message_ptr message) {
	if (!message) {
		mIncomingQueue.stop();
		enqueueRecv();
		return;
	}

	PLOG_VERBOSE << "Incoming size=" << message->size();
	mPacketsReceived.fetch_add(1, std::memory_order_relaxed);
	mBytesReceived.fetch_add(message->size(), std::memory_order_relaxed);
	if (mIncomingQueue.tryPush(std::move(message))) {
		processRecv();
	} else {
		PLOG_VERBOSE << "DTLS incoming queue is full, dropping";
	}
}

bool DtlsTransport::outgoing(message_ptr message) {
	message->dscp = mCurrentDscp;

	const size_t size = message->size();
	bool result = Transport::outgoing(std::move(message));
	if (result) {
		mPacketsSent.fetch_add(1, std::memory_order_relaxed);
		mBytesSent.fetch_add(size, std::memory_order_relaxed);
	}
	mOutgoingResult = result;
	return result;
}

bool DtlsTransport::demuxMessage(message_ptr) {
	// Dummy
	return false;
}

void DtlsTransport::postHandshake() {
	// Dummy
}

void DtlsTransport::processIncoming() {
	// Requires mRecvMutex to be locked
	if (state() != State::Connecting && state() != State::Connected)
		return;

	try {
		message_vector processed;
		bool open = true;
		while (open && mIncomingQueue.running()) {
			auto pending = mIncomingQueue.popAll();
			if (pending.empty()) {
				// No more messages pending, handle timeout if connecting
				if (state() == State::Connecting)
					handleTimeout();

				return;
			}

			while (open && !pending.empty()) {
				// The answers to a few datagrams, for instance acknowledgements, are sent together
				BatchScope batch(*this);
				for (int i = 0; i < MAX_INCOMING_BATCH && open && !pending.empty(); ++i) {
					message_ptr message = std::move(pending.front());
					pending.pop();
					if (demuxMessage(message))
						continue;

					open = processDatagram(*message);
					processed.push_back(std::move(message));
				}
			}
			recycleIncoming(processed);
		}

		std::lock_guard lock(mSslMutex);
		SSL_shutdown(mSsl);

	} catch (const std::exception &e) {
		PLOG_ERROR << "DTLS recv: " << e.what();
	}

	if (state() == State::Connected) {
		PLOG_INFO << "DTLS closed";
		changeState(State::Disconnected);
		recv(nullptr);
	} else {
		PLOG_ERROR << "DTLS handshake failed";
		changeState(State::Failed);
	}
}

bool DtlsTransport::processDatagram(const Message &message) {
	const size_t bufferSize = 4096;
	bool written = false;
	if (state() == State::Connecting) {
		// Continue the handshake
		int ret, err;
		{
			std::lock_guard lock(mSslMutex);
			BIO_write(mInBio, message.data(), int(message.size()));
			written = true;
			ret = SSL_do_handshake(mSsl);
			err = SSL_get_error(mSsl, ret);
		}

		if (openssl::check_error(err, "Handshake failed", mSsl)) {
			// RFC 8261: DTLS MUST support sending messages larger than the current path MTU
			// See https://www.rfc-editor.org/rfc/rfc8261.html#section-5
			{
				std::lock_guard lock(mSslMutex);
				SSL_set_mtu(mSsl, bufferSize + 1);
			}

			PLOG_INFO << "DTLS handshake finished";
			postHandshake();
			changeState(State::Connected);
		}
	}

	if (state() != State::Connected)
		return true;

	// OpenSSL keeps the records that arrive before the end of the handshake, so there can be more
	// than one to read
	byte buffer[bufferSize];
	bool pending = true;
	while (pending) {
		int ret, err;
		{
			std::lock_guard lock(mSslMutex);
			if (!std::exchange(written, true))
				BIO_write(mInBio, message.data(), int(message.size()));
			ret = SSL_read(mSsl, buffer, bufferSize);
			err = SSL_get_error(mSsl, ret);
			pending = ret > 0 && (SSL_has_pending(mSsl) || BIO_pending(mInBio) > 0);
		}

		if (err == SSL_ERROR_ZERO_RETURN) {
			PLOG_DEBUG << "TLS connection cleanly closed";
			return false;
		}

		if (openssl::check_error(err)) {
			if (mDecrypted.use_count() != 1) // the layer above usually does not keep it
				mDecrypted = make_message(0);

			mDecrypted->assign(buffer, buffer + ret);
			recv(mDecrypted);
		}
	}
	return true;
}

void DtlsTransport::handleTimeout() {
	std::lock_guard lock(mSslMutex);

	// Warning: This function breaks the usual return value convention
	int ret = DTLSv1_handle_timeout(mSsl);
	if (ret < 0) {
		throw std::runtime_error("Handshake timeout"); // write BIO can't fail
	} else if (ret > 0) {
		LOG_VERBOSE << "DTLS retransmit done";
	}

	struct timeval tv = {};
	if (DTLSv1_get_timeout(mSsl, &tv)) {
		auto timeout = milliseconds(tv.tv_sec * 1000 + tv.tv_usec / 1000);
		LOG_VERBOSE << "DTLS retransmit timeout is " << timeout.count() << "ms";
		scheduleRecv(std::chrono::steady_clock::now() + timeout);
	}
}

unsigned int DtlsTransport::TimerCallback(SSL * /*ssl*/, unsigned int previous) {
	// RFC 9147 recommends less than the default of 1s for time-sensitive applications like WebRTC.
	// See https://www.rfc-editor.org/rfc/rfc9147.html#section-5.8.2
	// Doubling every time would leave 3 attempts between 4 and 32 seconds, which is not enough
	// when the network loses packets or comes back after an outage. OpenSSL gives up after 12
	// timeouts, so these add up to roughly 32 seconds.
	static const unsigned int seconds = 1000000; // microseconds
	static const unsigned int timeouts[] = {seconds / 8, seconds / 4, seconds / 2, seconds,
	                                        // Different values tell equal timeouts apart
	                                        seconds + 1, seconds + 2, 2 * seconds, 2 * seconds + 1,
	                                        4 * seconds, 4 * seconds + 1, 8 * seconds,
	                                        8 * seconds + 1};
	for (unsigned int timeout : timeouts)
		if (timeout > previous)
			return timeout;
	return previous;
}

int DtlsTransport::CertificateCallback(int /*preverify_ok*/, X509_STORE_CTX *ctx) {
	SSL *ssl =
	    static_cast<SSL *>(X509_STORE_CTX_get_ex_data(ctx, SSL_get_ex_data_X509_STORE_CTX_idx()));
	auto *t =
	    static_cast<DtlsTransport *>(SSL_get_ex_data(ssl, DtlsTransport::TransportExIndex));

	X509 *crt = X509_STORE_CTX_get_current_cert(ctx);
	string fingerprint = make_fingerprint(crt, t->mFingerprintAlgorithm);

	return t->mVerifierCallback(fingerprint) ? 1 : 0;
}

void DtlsTransport::InfoCallback(const SSL *ssl, int where, int ret) {
	auto *t =
	    static_cast<DtlsTransport *>(SSL_get_ex_data(ssl, DtlsTransport::TransportExIndex));

	if (where & SSL_CB_ALERT) {
		if (ret != 256) { // Close Notify
			PLOG_ERROR << "DTLS alert: " << SSL_alert_desc_string_long(ret);
		}
		t->mIncomingQueue.stop(); // Close the connection
	}
}

int DtlsTransport::BioMethodNew(BIO *bio) {
	BIO_set_init(bio, 1);
	BIO_set_data(bio, nullptr);
	BIO_set_shutdown(bio, 0);
	return 1;
}

int DtlsTransport::BioMethodFree(BIO *bio) {
	if (!bio)
		return 0;
	BIO_set_data(bio, nullptr);
	return 1;
}

int DtlsTransport::BioMethodWrite(BIO *bio, const char *in, int inl) {
	if (inl <= 0)
		return inl;
	auto transport = reinterpret_cast<DtlsTransport *>(BIO_get_data(bio));
	if (!transport)
		return -1;
	auto b = reinterpret_cast<const byte *>(in);
	const bool result = transport->outgoingDatagram(b, size_t(inl), transport->mCurrentDscp);
	if (result) {
		transport->mPacketsSent.fetch_add(1, std::memory_order_relaxed);
		transport->mBytesSent.fetch_add(size_t(inl), std::memory_order_relaxed);
	}
	transport->mOutgoingResult = result;
	return inl; // can't fail
}

long DtlsTransport::BioMethodCtrl(BIO * /*bio*/, int cmd, long /*num*/, void * /*ptr*/) {
	switch (cmd) {
	case BIO_CTRL_FLUSH:
		return 1;
	case BIO_CTRL_DGRAM_QUERY_MTU:
		return 0; // SSL_OP_NO_QUERY_MTU must be set
	case BIO_CTRL_WPENDING:
	case BIO_CTRL_PENDING:
		return 0;
	default:
		break;
	}
	return 0;
}

#endif

} // namespace rtc::impl
