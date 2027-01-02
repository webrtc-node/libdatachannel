/**
 * Copyright (c) 2019-2021 Paul-Louis Ageneau
 *
 * This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at https://mozilla.org/MPL/2.0/.
 */

#ifndef RTC_IMPL_SCTP_TRANSPORT_H
#define RTC_IMPL_SCTP_TRANSPORT_H

#include "common.hpp"
#include "configuration.hpp"
#include "global.hpp"
#include "processor.hpp"
#include "streamqueue.hpp"
#include "transport.hpp"

#include <condition_variable>
#include <functional>
#include <limits>
#include <map>
#include <mutex>

#include "usrsctp.h"

namespace rtc::impl {

class SctpTransport final : public Transport, public std::enable_shared_from_this<SctpTransport> {
public:
	static void Init();
	static void SetSettings(const SctpSettings &s);
	static void Cleanup();

	using amount_callback =
	    std::function<void(uint16_t streamId, size_t amount, size_t messages)>;

	struct Ports {
		uint16_t local = DEFAULT_SCTP_PORT;
		uint16_t remote = DEFAULT_SCTP_PORT;
	};

	SctpTransport(shared_ptr<Transport> lower, const Configuration &config, Ports ports,
	              message_callback recvCallback, amount_callback bufferedAmountCallback,
	              state_callback stateChangeCallback);
	~SctpTransport();

	void onBufferedAmount(amount_callback callback);

	// Called when the remote peer has processed the reset of a stream, set it before start()
	std::function<void(uint16_t stream)> onResetDone;

	void start() override;
	void stop() override;
	bool send(message_ptr message) override; // false if buffered
	bool flush();
	void closeStream(unsigned int stream);
	void close();

	// Stop reading messages, so the receive window eventually stops the remote peer.
	// Each pause needs a matching resume. Closing a paused transport discards the rest.
	void pauseRecv();
	void resumeRecv();
	void drainRecv();

	unsigned int maxStream() const;

	// Stats
	void clearStats();
	size_t bytesSent();
	size_t bytesReceived();
	optional<std::chrono::milliseconds> rtt();

private:
	// Order seems wrong but these are the actual values
	// See https://datatracker.ietf.org/doc/html/draft-ietf-rtcweb-data-channel-13#section-8
	enum PayloadId : uint32_t {
		PPID_CONTROL = 50,
		PPID_STRING = 51,
		PPID_BINARY_PARTIAL = 52,
		PPID_BINARY = 53,
		PPID_STRING_PARTIAL = 54,
		PPID_STRING_EMPTY = 56,
		PPID_BINARY_EMPTY = 57
	};

	struct sockaddr_conn getSockAddrConn(uint16_t port);

	void connect();
	void shutdown();
	void incoming(message_ptr message) override;

	void doRecv();
	void recvInline();
	int readMessages(int limit = std::numeric_limits<int>::max());
	void doFlush();
	void flushInline();
	void enqueueRecv();
	void enqueueFlush();
	bool isRecvPaused() const;
	bool trySendQueue(int limit = std::numeric_limits<int>::max());
	bool trySendMessage(const message_ptr &message);
	bool growSendBuffer();
	void updateBufferedAmount(const message_ptr &message, bool queued);
	void triggerBufferedAmount(uint16_t streamId, size_t amount, size_t messages);
	void sendReset(uint16_t streamId);

	void handleUpcall() noexcept;
	int handleWrite(byte *data, size_t len, uint8_t tos, uint8_t set_df) noexcept;

	void processData(binary &&data, uint16_t sid, PayloadId ppid);
	void processNotification(const union sctp_notification *notify, size_t len);

	const size_t mMaxMessageSize;
	const Ports mPorts;
	struct socket *mSock;
	std::optional<uint16_t> mNegotiatedStreamsCount;

	Processor mProcessor;
	std::atomic<int> mPendingRecvCount = 0;
	std::atomic<int> mRecvPauseCount = 0;
	std::atomic<bool> mClosing = false;
	std::atomic<bool> mDraining = false;
	std::atomic<int> mPendingFlushCount = 0;
	std::atomic<bool> mManyMessages = false; // the last task read too many messages to do inline
	std::mutex mRecvMutex;
	std::recursive_mutex mSendMutex; // buffered amount callback is synchronous
	StreamQueue mSendQueue;
	bool mSendShutdown = false;
	size_t mSendBufferSize = 0;
	uint32_t mMinRtt = 0; // in milliseconds
	std::chrono::steady_clock::time_point mNextSendBufferCheck = {};
	struct Buffered {
		size_t amount = 0;
		size_t messages = 0;
	};
	std::map<uint16_t, Buffered> mBuffered;
	synchronized_callback<uint16_t, size_t, size_t> mBufferedAmountCallback;

	std::mutex mWriteMutex;
	std::condition_variable mWrittenCondition;
	std::atomic<bool> mWritten = false;     // written outside lock
	std::atomic<bool> mWrittenOnce = false; // same

	binary mPartialMessage, mPartialNotification;
	binary mPartialStringData, mPartialBinaryData;

	// Stats
	std::atomic<size_t> mBytesSent = 0, mBytesReceived = 0;

	static void UpcallCallback(struct socket *sock, void *arg, int flags);
	static int WriteCallback(void *sctp_ptr, void *data, size_t len, uint8_t tos, uint8_t set_df);
	static void DebugCallback(const char *format, ...);

	// Upcalls triggered by the packet that the current thread is processing
	struct InputUpcalls {
		SctpTransport *transport = nullptr;
		bool read = false;
		bool write = false;
	};
	static thread_local InputUpcalls *CurrentInput;

	class InstancesSet;
	static InstancesSet* Instances;
};

} // namespace rtc::impl

#endif
