/**
 * Copyright (c) 2019-2020 Paul-Louis Ageneau
 *
 * This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at https://mozilla.org/MPL/2.0/.
 */

#ifndef RTC_IMPL_ICE_TRANSPORT_H
#define RTC_IMPL_ICE_TRANSPORT_H

#include "candidate.hpp"
#include "common.hpp"
#include "configuration.hpp"
#include "description.hpp"
#include "global.hpp"
#include "transport.hpp"
#include "rtc/peerconnection.hpp"

#if !USE_NICE
#include <juice/juice.h>
#else
#include <nice/agent.h>
#endif

#include <atomic>
#include <chrono>
#include <deque>
#include <mutex>
#include <thread>
#include <utility>
#include <vector>

namespace rtc::impl {

class IceTransport : public Transport {
public:
	static void Init();
	static void Cleanup();
#if !USE_NICE
	static void InitLogging(); // follows the current level of the logger
#endif

	enum class GatheringState { New = 0, InProgress = 1, Complete = 2 };

	using candidate_callback = std::function<void(const Candidate &candidate)>;
	using gathering_state_callback = std::function<void(GatheringState state)>;

	IceTransport(const Configuration &config, candidate_callback candidateCallback,
	             state_callback stateChangeCallback,
	             gathering_state_callback gatheringStateChangeCallback);
	~IceTransport();
	std::function<void(rtc::PeerConnection::IceUpdate)> onIceUpdate;

	Description::Role role() const;
	GatheringState gatheringState() const { return mGatheringState; }
	Description getLocalDescription(Description::Type type) const;
	void setRemoteDescription(const Description &description);
	bool addRemoteCandidate(const Candidate &candidate);
	void gatherLocalCandidates(string mid, std::vector<IceServer> additionalIceServers = {});
	void setIceAttributes(string uFrag, string pwd);
#if !USE_NICE
	bool clearRemoteDescription();
	void setIceConfiguration(TransportPolicy policy, std::vector<IceServer> servers);

	// An ICE restart runs a second agent next to the current one, which keeps carrying data until
	// the new one connects. Descriptions, candidates and gathering then apply to the new agent.
	bool canRestart() const;
	// A restart that was already negotiated goes on until the one that replaces it connects, as an
	// offer to restart again might be rolled back.
	void restart();
	void cancelRestart();
	void reportHeldCandidates(); // after cancelRestart(), once the local description is restored
	void reset(); // discards the agent and its candidates if nothing was negotiated
	bool isRestarting() const;
	void destroyRetiredAgent(); // the oldest one
	void failIfLost(std::chrono::steady_clock::duration timeout);
	std::function<void(size_t retiredCount)> onAgentRetired;
	std::function<void()> onAgentLost;
#endif

	optional<string> getLocalAddress() const;
	optional<string> getRemoteAddress() const;

	bool send(message_ptr message) override; // false if dropped

#if !USE_NICE
	bool sendDatagram(const byte *data, size_t size, unsigned int dscp) override;
	void beginBatch() override;
	void endBatch() override;
	void recycle(message_vector &messages) override;
#endif

	bool getSelectedCandidatePair(Candidate *local, Candidate *remote);

private:
	bool outgoing(message_ptr message) override;

	void changeGatheringState(GatheringState state);

	void processStateChange(unsigned int state);
	void processCandidate(const string &candidate);
	void processGatheringDone();
	void processTimeout();

	void addIceServer(IceServer server);

	std::atomic<Description::Role> mRole;
	string mMid;
	std::chrono::milliseconds mTrickleTimeout;
	std::atomic<GatheringState> mGatheringState;

	candidate_callback mCandidateCallback;
	gathering_state_callback mGatheringStateChangeCallback;

#if !USE_NICE
	using agent_ptr = shared_ptr<juice_agent_t>;
	agent_ptr createAgent();
	static void destroyAgent(agent_ptr agent);
	agent_ptr currentAgent() const;
	agent_ptr latestAgent() const; // the restarting agent if there is one
	bool isLatestAgent(const juice_agent_t *agent) const;
	void reportRetiredAgents(size_t previousCount, size_t count);
	bool acceptUpdate(juice_agent_t *agent, juice_state_t &state, bool unresponsive, bool &lost);
	void applyIceServers(juice_agent_t *agent, TransportPolicy policy,
	                     const std::vector<IceServer> &servers);

	const Configuration mConfig;
	// Taken by libjuice callbacks, so never call anything in libjuice that locks with it held.
	mutable std::mutex mGenerationsMutex;
	agent_ptr mAgent, mNextAgent;
	agent_ptr mHeldAgent; // negotiated but not connected yet when mNextAgent replaced it
	std::deque<agent_ptr> mRetiredAgents;
	// Of the generation that is the latest again if the restart is cancelled
	GatheringState mPreviousGatheringState = GatheringState::New;
	std::vector<string> mHeldCandidates;
	GatheringState mCurrentGatheringState = GatheringState::New; // of mAgent below mHeldAgent
	bool mNextNegotiated = false; // mNextAgent has a remote description
	bool mRestarted = false;
	bool mAgentLost = false;
	std::chrono::steady_clock::time_point mAgentLostAt;
	std::vector<IceServer> mIceServers;
	optional<std::pair<string, string>> mIceAttributes; // set by the user
	std::mutex mConfigurationMutex;

	// Outgoing datagrams, stored one after another
	std::mutex mBatchMutex;
	int mBatchDepth = 0;
	unsigned int mBatchDscp = 0;
	size_t mBatchSize = 0;
	std::vector<char> mBatch;
	std::vector<uint16_t> mBatchSizes;
	bool flushBatch(); // false if some remain

	// Received messages to use again. Allocating here and freeing in the thread that reads them would
	// make both threads compete for the allocator.
	std::mutex mRecycledMutex;
	message_vector mRecycled;
	message_vector mSpare; // only used by the thread that receives
	message_ptr makeIncoming(const byte *data, size_t size);
	// libjuice only locks an agent once it is gathering. Until then, resolver threads adding
	// remote candidates must be kept apart from each other and from the signaling thread.
	mutable std::mutex mAgentMutex;
	std::mutex mMidMutex;
	string snapshotMid() {
		std::lock_guard lock(mMidMutex);
		return mMid;
	}
	void setMid(string mid) {
		std::lock_guard lock(mMidMutex);
		mMid = std::move(mid);
	}
	TransportPolicy mPolicy = TransportPolicy::All;
	int mTurnServersAdded = 0;

	static void IceUpdateCallback(juice_agent_t *, const juice_ice_update_t *, void *);
	static void CandidateCallback(juice_agent_t *agent, const char *sdp, void *user_ptr);
	static void GatheringDoneCallback(juice_agent_t *agent, void *user_ptr);
	static void RecvCallback(juice_agent_t *agent, const char *data, size_t size, void *user_ptr);
	static void LogCallback(juice_log_level_t level, const char *message);
#else
	class MainLoopWrapper {
	public:
		MainLoopWrapper();
		~MainLoopWrapper();
		GMainLoop *get() const;

	private:
		unique_ptr<GMainLoop, void (*)(GMainLoop *)> mMainLoop;
		std::thread mThread;
	};
	static MainLoopWrapper *MainLoop;

	unique_ptr<NiceAgent, void (*)(NiceAgent *)> mNiceAgent;
	uint32_t mStreamId = 0;
	guint mTimeoutId = 0;
	std::mutex mOutgoingMutex;
	unsigned int mOutgoingDscp;

	static string AddressToString(const NiceAddress &addr);

	static void CandidateCallback(NiceAgent *agent, NiceCandidate *candidate, gpointer userData);
	static void GatheringDoneCallback(NiceAgent *agent, guint streamId, gpointer userData);
	static void StateChangeCallback(NiceAgent *agent, guint streamId, guint componentId,
	                                guint state, gpointer userData);
	static void RecvCallback(NiceAgent *agent, guint stream_id, guint component_id, guint len,
	                         gchar *buf, gpointer userData);
	static gboolean TimeoutCallback(gpointer userData);
	static void LogCallback(const gchar *log_domain, GLogLevelFlags log_level, const gchar *message,
	                        gpointer user_data);
#endif
};

} // namespace rtc::impl

#endif
