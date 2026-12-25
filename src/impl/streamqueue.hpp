/**
 * Copyright (c) 2026 Paul-Louis Ageneau
 *
 * This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at https://mozilla.org/MPL/2.0/.
 */

#ifndef RTC_IMPL_STREAM_QUEUE_H
#define RTC_IMPL_STREAM_QUEUE_H

#include "common.hpp"
#include "message.hpp"

#include <atomic>
#include <queue>
#include <unordered_map>

namespace rtc::impl {

// Messages waiting to be sent, in order for each stream. The streams take turns, so a message does
// not wait for everything that other streams have queued before it.
// The caller must synchronize all calls except stop().
class StreamQueue final {
public:
	void stop() { mStopping = true; }
	bool running() const { return !mTurns.empty() || !mStopping; }

	void push(message_ptr message) {
		if (mStopping)
			return;

		const auto stream = message->stream;
		auto &messages = mMessages[stream];
		if (messages.empty())
			mTurns.push(stream);

		messages.push(std::move(message));
	}

	// Returns the next message, which stays the same until pop() is called
	message_ptr peek() const {
		return !mTurns.empty() ? mMessages.at(mTurns.front()).front() : nullptr;
	}

	void pop() {
		const auto stream = mTurns.front();
		mTurns.pop();

		auto it = mMessages.find(stream);
		it->second.pop();
		if (it->second.empty())
			mMessages.erase(it);
		else
			mTurns.push(stream);
	}

private:
	using stream_t = decltype(Message::stream);

	std::unordered_map<stream_t, std::queue<message_ptr>> mMessages; // never empty for a stream
	std::queue<stream_t> mTurns; // each stream with messages once, the next one first
	std::atomic<bool> mStopping = false;
};

} // namespace rtc::impl

#endif
