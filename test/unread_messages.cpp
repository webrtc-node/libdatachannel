/**
 * Copyright (c) 2026 Paul-Louis Ageneau
 *
 * This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at https://mozilla.org/MPL/2.0/.
 */

#include "rtc/rtc.hpp"
#include "test.hpp"

#include <algorithm>
#include <atomic>
#include <chrono>
#include <functional>
#include <memory>
#include <thread>
#include <vector>

using namespace rtc;
using namespace std;

namespace {

Configuration manualNegotiation() {
	Configuration config;
	config.disableAutoNegotiation = true;
	return config;
}

struct Pair {
	Pair() : pc1(manualNegotiation()), pc2(manualNegotiation()) {
		pc1.onLocalDescription([this](Description sdp) {
			pc2.setRemoteDescription(sdp);
			pc2.setLocalDescription();
		});
		pc1.onLocalCandidate([this](Candidate candidate) { pc2.addRemoteCandidate(candidate); });
		pc2.onLocalDescription([this](Description sdp) { pc1.setRemoteDescription(sdp); });
		pc2.onLocalCandidate([this](Candidate candidate) { pc1.addRemoteCandidate(candidate); });

		DataChannelInit init;
		init.negotiated = true;
		init.id = 1;
		receiver = pc2.createDataChannel("unread", init);
		sender = pc1.createDataChannel("unread", init);
		pc1.setLocalDescription();
	}

	bool isOpen() const { return sender->isOpen() && receiver->isOpen(); }

	PeerConnection pc1, pc2;
	shared_ptr<DataChannel> sender, receiver;
	atomic<int> received = 0;
	atomic<bool> ordered = true;
};

bool waitFor(function<bool()> condition) {
	for (int attempts = 100; attempts > 0; --attempts) {
		if (condition())
			return true;
		this_thread::sleep_for(100ms);
	}
	return condition();
}

} // namespace

// Channels that nobody reads must not hold up the threads other connections need.
TestResult test_unread_messages() {
	InitLogger(LogLevel::Warning);

	const int messagesCount = 5000;
	vector<unique_ptr<Pair>> pairs;
	for (unsigned int i = 0; i < max(4u, thread::hardware_concurrency()); ++i)
		pairs.push_back(make_unique<Pair>());

	if (!waitFor([&]() {
		    return all_of(pairs.begin(), pairs.end(), [](const auto &pair) { return pair->isOpen(); });
	    }))
		return TestResult(false, "DataChannels are not open");

	for (auto &pair : pairs)
		for (int i = 0; i < messagesCount; ++i)
			pair->sender->send(to_string(i));
	this_thread::sleep_for(1s);

	Pair other;
	if (!waitFor([&]() { return other.isOpen(); }))
		return TestResult(false, "Unread messages block an unrelated connection");

	for (auto &pair : pairs)
		pair->receiver->onMessage([pair = pair.get()](message_variant message) {
			if (get<string>(message) != to_string(pair->received++))
				pair->ordered = false;
		});

	if (!waitFor([&]() {
		    return all_of(pairs.begin(), pairs.end(),
		                  [&](const auto &pair) { return pair->received == messagesCount; });
	    }))
		return TestResult(false, "Unread messages were not delivered later");

	for (auto &pair : pairs)
		if (!pair->ordered)
			return TestResult(false, "Unread messages were delivered out of order");

	return TestResult(true);
}

// Pausing must stop the sender through flow control without losing any message.
TestResult test_receive_paused() {
	InitLogger(LogLevel::Warning);

	Pair pair;
	if (!waitFor([&]() { return pair.isOpen(); }))
		return TestResult(false, "DataChannels are not open");

	const int messagesCount = 400;
	const size_t messageSize = 64 * 1024;
	pair.receiver->onMessage([&pair](message_variant message) {
		if (get<binary>(message).empty())
			return;
		if (int(get<binary>(message)[0]) != pair.received % 256)
			pair.ordered = false;
		if (++pair.received == 1)
			pair.pc2.setReceivePaused(true);
	});
	for (int i = 0; i < messagesCount; ++i)
		pair.sender->send(binary(messageSize, byte(i % 256)));

	this_thread::sleep_for(1s);
	if (pair.received != 1)
		return TestResult(false, "Messages were delivered while paused");
	if (pair.sender->bufferedAmount() < messagesCount * messageSize / 2)
		return TestResult(false, "The sender was not stopped");

	// Empty messages wait too, although they add no bytes
	const size_t bufferedAmount = pair.sender->bufferedAmount();
	const size_t bufferedMessages = pair.sender->bufferedMessages();
	for (int i = 0; i < 10; ++i)
		pair.sender->send(binary());
	if (pair.sender->bufferedAmount() != bufferedAmount ||
	    pair.sender->bufferedMessages() != bufferedMessages + 10)
		return TestResult(false, "Empty messages were not counted");

	pair.pc2.setReceivePaused(false);
	if (!waitFor([&]() { return pair.received == messagesCount; }))
		return TestResult(false, "Messages were lost after resuming");
	if (!pair.ordered)
		return TestResult(false, "Messages were delivered out of order");
	if (!waitFor([&]() { return pair.sender->bufferedMessages() == 0; }))
		return TestResult(false, "Sent messages are still counted");

	// Closing must complete while paused
	pair.pc2.setReceivePaused(true);
	pair.sender->send(string("unread"));
	pair.pc2.close();
	if (!waitFor([&]() {
		    return pair.pc2.state() == PeerConnection::State::Closed &&
		           pair.pc1.state() == PeerConnection::State::Closed;
	    }))
		return TestResult(false, "A paused connection did not close");

	return TestResult(true);
}

// A pause can begin while the transport reads a message. It must still be delivered.
TestResult test_receive_pause_race() {
	InitLogger(LogLevel::Warning);

	Pair pair;
	if (!waitFor([&]() { return pair.isOpen(); }))
		return TestResult(false, "DataChannels are not open");

	const int messagesCount = 4000;
	const size_t messageSize = 16 * 1024;
	pair.receiver->onMessage([&pair, messageSize](message_variant message) {
		const auto &data = get<binary>(message);
		if (data.size() != messageSize || int(data[0]) != pair.received % 256)
			pair.ordered = false;
		++pair.received;
	});
	for (int i = 0; i < messagesCount; ++i)
		pair.sender->send(binary(messageSize, byte(i % 256)));

	bool complete = false;
	for (int i = 0; i < 100000 && !complete; ++i) {
		pair.pc2.setReceivePaused(true);
		this_thread::sleep_for(50us);
		pair.pc2.setReceivePaused(false);
		this_thread::sleep_for(100us);
		complete = pair.received == messagesCount;
	}
	if (!pair.ordered)
		return TestResult(false, "Messages were lost, truncated or reordered");
	if (!waitFor([&]() { return pair.received == messagesCount; }))
		return TestResult(false, "Messages were lost while toggling the pause");

	return TestResult(true);
}

// Messages received before the remote peer closes must be delivered, even while paused.
TestResult test_receive_paused_remote_close() {
	InitLogger(LogLevel::Warning);

	const int messagesCount = 8;
	for (int round = 0; round < 10; ++round) {
		Pair pair;
		if (!waitFor([&]() { return pair.isOpen(); }))
			return TestResult(false, "DataChannels are not open");

		atomic<int> receivedBeforeState = -1;
		pair.pc2.onStateChange([&](PeerConnection::State) { receivedBeforeState = pair.received.load(); });
		pair.receiver->onMessage([&pair](message_variant message) {
			if (int(get<binary>(message)[0]) != pair.received++)
				pair.ordered = false;
		});
		pair.pc2.setReceivePaused(true);
		for (int i = 0; i < messagesCount; ++i)
			pair.sender->send(binary(64 * 1024, byte(i)));
		pair.pc1.close();
		if (!waitFor([&]() { return pair.pc1.state() == PeerConnection::State::Closed; }))
			return TestResult(false, "The sender did not close");

		pair.pc2.setReceivePaused(false);
		if (!waitFor([&]() { return pair.pc2.state() == PeerConnection::State::Closed; }))
			return TestResult(false, "The receiver did not close");
		if (pair.received != messagesCount || receivedBeforeState != messagesCount)
			return TestResult(false, "Messages were lost or reported after the state change");
		if (!pair.ordered)
			return TestResult(false, "Messages were delivered out of order");
	}

	return TestResult(true);
}
