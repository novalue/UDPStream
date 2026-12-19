#pragma once

#include <string>
#include <atomic>
#include <mutex>
#include <thread>
#include <set>
#include <chrono>
#include <algorithm>
#include <functional>
#include <map>
#include <type_traits>
#include <filesystem>
#include <fstream>
#include <sstream>
#include <vector>

#include "../type_log.h"
#include "../type_string.h"
#include "enum.h"
#include "fsm_graph.h"

namespace core {

	// fsm_definition: what a machine is made of (states, events, timers, transitions, guards and actions), built once with
	// Create* and Add*. fsm_instance: one machine running a definition, with its own context, current state and timers.
	// Any number of instances share one definition, so a machine per client costs only its instance:
	//
	//   session_definition definition("session", STATES_E::AUTHENTICATING);   // Create*, Add* once
	//   session_instance session(definition, sessionContext, clientId);         // per client
	//
	// fsm: a definition with its own single instance, for a machine that runs once.
	//
	// A definition is frozen when an instance first runs (Initialize, Invoke or CyclicRoutine): it is then read-only and can
	// be shared by instances on any thread, and a later Create* or Add* is an issue that stops every instance using it.
	//
	// Issues and warnings, of the definition and of its instances, are kept and counted (GetIssuesCount, GetWarningsCount)
	// and written to the definition's log sink, if any, with the source "fsm".
	template<typename CONTEXT_S, typename INFO_S, typename STATES_E, typename EVENTS_E, typename TIMERS_E, typename TRANSITIONS_E, typename GUARDS_E, typename ACTIONS_E>
	class fsm_definition {
		template<typename INSTANCE_CONTEXT_S, typename INSTANCE_INFO_S, typename INSTANCE_STATES_E, typename INSTANCE_EVENTS_E, typename INSTANCE_TIMERS_E, typename INSTANCE_TRANSITIONS_E, typename INSTANCE_GUARDS_E, typename INSTANCE_ACTIONS_E, typename INSTANCE_LOCK_T>
		friend class fsm_instance;
		template<typename GRAPH_CONTEXT_S, typename GRAPH_INFO_S, typename GRAPH_STATES_E, typename GRAPH_EVENTS_E, typename GRAPH_TIMERS_E, typename GRAPH_TRANSITIONS_E, typename GRAPH_GUARDS_E, typename GRAPH_ACTIONS_E, typename GRAPH_LOCK_T>
		friend void DefaultFsmGraphGenerator(const fsm_instance<GRAPH_CONTEXT_S, GRAPH_INFO_S, GRAPH_STATES_E, GRAPH_EVENTS_E, GRAPH_TIMERS_E, GRAPH_TRANSITIONS_E, GRAPH_GUARDS_E, GRAPH_ACTIONS_E, GRAPH_LOCK_T>& p_Fsm, std::ofstream& p_OutputFile);
	public:
		ENUM_DEFINE_V(
			GUARD_STATE_E,
			CLOSED,
			OPENED
		);

		enum class TIMER_STATE_E
		{
			CREATED,
			STOPPED,
			RUNNING,
			ELAPSED,
			CONSUMED
		};

		typedef std::function<void(CONTEXT_S& p_Context, const INFO_S& p_Info, const STATES_E& p_State, const ACTIONS_E& p_Action)> ActionFct;
		typedef std::function<GUARD_STATE_E(const CONTEXT_S& p_Context, const INFO_S& p_Info, const STATES_E& p_State, const GUARDS_E& p_Guard)> GuardFct;

		fsm_definition(const std::string& p_Name, const STATES_E p_InitialState)
			: m_Name(p_Name), m_InitialState(p_InitialState)
		{
		}

		// Instances refer to their definition.
		fsm_definition(const fsm_definition&) = delete;
		fsm_definition& operator=(const fsm_definition&) = delete;

		// ================================================================================================================================

		const std::string& GetName() const { return m_Name; }
		STATES_E GetInitialState() const { return m_InitialState; }

		// False after an issue in the definition: its instances then refuse to run.
		bool IsFunctional() const { return m_IsFunctional.load(std::memory_order_acquire); }
		bool IsFrozen() const { return m_IsFrozen.load(std::memory_order_acquire); }

		size_t GetWarningsCount() const {
			const std::scoped_lock lock(m_LogMutex);
			return m_LogWarnings.size();
		}

		size_t GetIssuesCount() const {
			const std::scoped_lock lock(m_LogMutex);
			return m_LogIssues.size();
		}

		// Set before Create* and Add* to also log the issues of the definition. The sink must outlive the definition.
		void SetLogSink(nv::log_sink* p_Sink) { m_LogSink.store(p_Sink, std::memory_order_release); }

		// ================================================================================================================================

		void CreateAction(const ACTIONS_E p_Action, const std::string& p_ActionName, ActionFct p_ActionFct)
		{
			if (IsConfigurable("[fsm::CreateAction()]") == false) return;
			if (m_Actions.find(p_Action) == m_Actions.end())
			{
				m_Actions.insert(std::pair<ACTIONS_E, fsm_action_data>(p_Action, { p_Action, p_ActionName, p_ActionFct }));
			}
			else
			{
				LogWarning<"Action %^(%^) already recorded">(p_ActionName, toIntegral(p_Action));
			}
		}

		void CreateGuard(const GUARDS_E p_Guard, const std::string& p_GuardName, GuardFct p_GuardFct)
		{
			if (IsConfigurable("[fsm::CreateGuard()]") == false) return;
			if (m_Guards.find(p_Guard) == m_Guards.end())
			{
				m_Guards.insert(std::pair<GUARDS_E, fsm_guard_data>(p_Guard, { p_Guard, m_GuardCount++, p_GuardFct, p_GuardName }));
			}
			else
			{
				LogWarning<"Guard %^(%^) already recorded">(p_GuardName, toIntegral(p_Guard));
			}
		}

		void CreateTransition(const TRANSITIONS_E p_Transition, const std::string& p_TransitionName, const STATES_E p_State)
		{
			if (IsConfigurable("[fsm::CreateTransition()]") == false) return;
			if (m_Transitions.find(p_Transition) == m_Transitions.end())
			{
				m_Transitions.insert(std::pair<TRANSITIONS_E, fsm_transition_data>(p_Transition, { p_Transition, p_TransitionName, p_State }));
			}
			else
			{
				LogWarning<"Transition %^(%^) already recorded">(p_TransitionName, toIntegral(p_Transition));
			}
		}

		void CreateTimer(const TIMERS_E p_Timer, const std::string& p_TimerName, const std::chrono::nanoseconds& p_Duration)
		{
			if (IsConfigurable("[fsm::CreateTimer()]") == false) return;
			if (m_Timers.find(p_Timer) == m_Timers.end())
			{
				m_Timers.insert(std::pair<TIMERS_E, fsm_timer_data>(p_Timer, { p_Timer, m_TimerCount++, p_TimerName, p_Duration }));
			}
			else
			{
				LogWarning<"Timer %^(%^) already recorded">(p_TimerName, toIntegral(p_Timer));
			}
		}

		void CreateEvent(const EVENTS_E p_Event, const std::string& p_EventName)
		{
			if (IsConfigurable("[fsm::CreateEvent()]") == false) return;
			if (m_Events.find(p_Event) == m_Events.end())
			{
				m_Events.insert(std::pair<EVENTS_E, fsm_event_data>(p_Event, { p_Event, p_EventName }));
			}
			else
			{
				LogWarning<"Event %^(%^) already recorded">(p_EventName, toIntegral(p_Event));
			}
		}

		void CreateState(const STATES_E p_State, const std::string& p_StateName)
		{
			if (IsConfigurable("[fsm::CreateState()]") == false) return;
			if (m_States.find(p_State) == m_States.end())
			{
				m_States.insert(std::pair<STATES_E, fsm_state_data>(p_State, { p_State, p_StateName }));
			}
			else
			{
				LogWarning<"State %^(%^) already recorded">(p_StateName, toIntegral(p_State));
			}
		}

		// ================================================================================================================================
		// Add action to a timer
		void AddAction(ACTIONS_E p_Action, TIMERS_E p_Timer) {
			if (IsConfigurable("[fsm::AddAction(ACTIONS_E, TIMERS_E)]") == false) return;
			const auto& timer = m_Timers.find(p_Timer);
			if (timer == m_Timers.end())
			{
				LogIssue<"[fsm::AddAction(ACTIONS_E, TIMERS_E)] Unknown timer [%^]">(toIntegral(p_Timer));
				return;
			}

			const auto& action = m_Actions.find(p_Action);
			if (action == m_Actions.end())
			{
				LogIssue<"[fsm::AddAction(ACTIONS_E, TIMERS_E)] Unknown action [%^]">(toIntegral(p_Action));
				return;
			}

			const auto& timerAction = std::find_if(timer->second.Actions.begin(), timer->second.Actions.end(), [p_Action](fsm_action_data* action) { return action->Id == p_Action; });
			if (timerAction == timer->second.Actions.end()) {
				timer->second.Actions.push_back(&action->second);
			}
			else {
				LogIssue<"[fsm::AddAction(ACTIONS_E, TIMERS_E)] The timer [%^] already executes the action [%^]">(toIntegral(p_Timer), toIntegral(p_Action));
			}
		}

		// Add action to a transition
		void AddAction(ACTIONS_E p_Action, TRANSITIONS_E p_Transition)
		{
			if (IsConfigurable("[fsm::AddAction(ACTIONS_E, TRANSITIONS_E)]") == false) return;
			const auto& transition = m_Transitions.find(p_Transition);
			if (transition == m_Transitions.end())
			{
				LogIssue<"[fsm::AddAction(ACTIONS_E, TRANSITIONS_E)] Unknown transition [%^]">(toIntegral(p_Transition));
				return;
			}

			const auto& action = m_Actions.find(p_Action);
			if (action == m_Actions.end())
			{
				LogIssue<"[fsm::AddAction(ACTIONS_E, TRANSITIONS_E)] Unknown action [%^]">(toIntegral(p_Action));
				return;
			}

			const auto insertion = transition->second.UActions.insert(p_Action);
			if (insertion.second == false) {
				LogIssue<"[fsm::AddAction(ACTIONS_E, TRANSITIONS_E)] The transition [%^] already executes the action [%^]">(
					toIntegral(p_Transition), toIntegral(p_Action));
			}
			else {
				// NOTE: Add a check of the action existing on the transition
				transition->second.Actions.push_back(&action->second);
			}
		}

		// Add action to an event in a state
		void AddAction(ACTIONS_E p_Action, EVENTS_E p_Event, STATES_E p_State)
		{
			if (IsConfigurable("[fsm::AddAction(ACTIONS_E, EVENTS_E, STATES_E)]") == false) return;
			const auto& state = m_States.find(p_State);
			if (state == m_States.end())
			{
				LogIssue<"[fsm::AddAction(ACTIONS_E, EVENTS_E, STATES_E)] Unknown state [%^]">(toIntegral(p_State));
				return;
			}

			const auto& event = m_Events.find(p_Event);
			if (event == m_Events.end())
			{
				LogIssue<"[fsm::AddAction(ACTIONS_E, EVENTS_E, STATES_E)] Unknown event [%^]">(toIntegral(p_Event));
				return;
			}

			const auto& action = m_Actions.find(p_Action);
			if (action == m_Actions.end())
			{
				LogIssue<"[fsm::AddAction(ACTIONS_E, EVENTS_E, STATES_E)] Unknown action [%^]">(toIntegral(p_Action));
				return;
			}

			const auto& stateEvent = state->second.Events.find(p_Event);
			if (stateEvent == state->second.Events.end())
			{
				const auto& eventCopy = state->second.Events.insert({ event->first, event->second });
				eventCopy.first->second.Actions.push_back(&action->second);
			}
			else
			{
				const auto& eventAction = std::find_if(stateEvent->second.Actions.begin(), stateEvent->second.Actions.end(), [p_Action](fsm_action_data* action) { return action->Id == p_Action; });
				if (eventAction == stateEvent->second.Actions.end()) {
					stateEvent->second.Actions.push_back(&action->second);
				}
				else {
					LogIssue<"[fsm::AddAction(ACTIONS_E, EVENTS_E, STATES_E)] Already contains the state [%^] with the event [%^] executing the action [%^]">(
						toIntegral(p_State), toIntegral(p_Event), toIntegral(p_Action));
				}
			}
		}

		// Add guard to an action
		void AddGuard(GUARDS_E p_Guard, ACTIONS_E p_Action)
		{
			if (IsConfigurable("[fsm::AddGuard(GUARDS_E, ACTIONS_E)]") == false) return;
			const auto& action = m_Actions.find(p_Action);
			if (action == m_Actions.end())
			{
				LogIssue<"[fsm::AddGuard(GUARDS_E, ACTIONS_E)] Unknown action [%^]">(toIntegral(p_Action));
				return;
			}

			const auto& guard = m_Guards.find(p_Guard);
			if (guard == m_Guards.end())
			{
				LogIssue<"[fsm::AddGuard(GUARDS_E, ACTIONS_E)] Unknown guard [%^]">(toIntegral(p_Guard));
				return;
			}

			const auto& actionGuard = std::find_if(action->second.Guards.begin(), action->second.Guards.end(), [p_Guard](fsm_guard_data* guard) { return guard->Id == p_Guard; });
			if (actionGuard == action->second.Guards.end()) {
				action->second.Guards.push_back(&guard->second);
			}
			else {
				LogIssue<"[fsm::AddGuard(GUARDS_E, ACTIONS_E)] Already contains the guard [%^] on the action [%^]">(toIntegral(p_Guard), toIntegral(p_Action));
			}
		}

		void AddEvent(EVENTS_E p_Event, STATES_E p_State)
		{
			if (IsConfigurable("[fsm::AddEvent(EVENTS_E, STATES_E)]") == false) return;
			const auto& state = m_States.find(p_State);
			if (state == m_States.end())
			{
				LogIssue<"[fsm::AddEvent(EVENTS_E, STATES_E)] Unknown state [%^]">(toIntegral(p_State));
				return;
			}

			const auto& event = m_Events.find(p_Event);
			if (event == m_Events.end())
			{
				LogIssue<"[fsm::AddEvent(EVENTS_E, STATES_E)] Unknown event [%^]">(toIntegral(p_Event));
				return;
			}

			const auto& stateEvent = state->second.Events.find(p_Event);
			if (stateEvent == state->second.Events.end())
			{
				state->second.Events.insert({ event->first, event->second });
			}
			else
			{
				LogIssue<"[fsm::AddEvent(EVENTS_E, STATES_E)] Already contains the state [%^] with the event [%^]">(toIntegral(p_State), toIntegral(p_Event));
			}
		}

		// Add guard to a timer
		void AddGuard(GUARDS_E p_Guard, TIMERS_E p_Timer)
		{
			if (IsConfigurable("[fsm::AddGuard(GUARDS_E, TIMERS_E)]") == false) return;
			const auto& timer = m_Timers.find(p_Timer);
			if (timer == m_Timers.end())
			{
				LogIssue<"[fsm::AddGuard(GUARDS_E, TIMERS_E)] Unknown timer [%^]">(toIntegral(p_Timer));
				return;
			}

			const auto& guard = m_Guards.find(p_Guard);
			if (guard == m_Guards.end())
			{
				LogIssue<"[fsm::AddGuard(GUARDS_E, TIMERS_E)] Unknown guard [%^]">(toIntegral(p_Guard));
				return;
			}

			const auto& timerGuard = std::find_if(timer->second.Guards.begin(), timer->second.Guards.end(), [p_Guard](fsm_guard_data* guard) { return guard->Id == p_Guard; });
			if (timerGuard == timer->second.Guards.end()) {
				timer->second.Guards.push_back(&guard->second);
			}
			else {
				LogIssue<"[fsm::AddGuard(GUARDS_E, TIMERS_E)] The timer [%^] already contains the guard [%^]">(toIntegral(p_Timer), toIntegral(p_Guard));
			}
		}

		// Add guard to a transition
		void AddGuard(GUARDS_E p_Guard, TRANSITIONS_E p_Transition)
		{
			if (IsConfigurable("[fsm::AddGuard(GUARDS_E, TRANSITIONS_E)]") == false) return;
			const auto& transition = m_Transitions.find(p_Transition);
			if (transition == m_Transitions.end())
			{
				LogIssue<"[fsm::AddGuard(GUARDS_E, TRANSITIONS_E)] Unknown transition [%^]">(toIntegral(p_Transition));
			}
			else
			{
				const auto& guard = m_Guards.find(p_Guard);
				if (guard == m_Guards.end())
				{
					LogIssue<"[fsm::AddGuard(GUARDS_E, TRANSITIONS_E)] Unknown guard [%^]">(toIntegral(p_Guard));
				}
				else
				{
					const auto& transitionGuard = std::find_if(transition->second.Guards.begin(), transition->second.Guards.end(), [p_Guard](fsm_guard_data* guard) { return guard->Id == p_Guard; });
					if (transitionGuard == transition->second.Guards.end()) {
						transition->second.Guards.push_back(&guard->second);
					}
					else {
						LogIssue<"[fsm::AddGuard(GUARDS_E, TRANSITIONS_E)] The transition [%^] already contains the guard [%^]">(
							toIntegral(p_Transition), toIntegral(p_Guard));
					}
				}
			}
		}

		// Add guard to an event in a state
		void AddGuard(GUARDS_E p_Guard, EVENTS_E p_Event, STATES_E p_State) {
			if (IsConfigurable("[fsm::AddGuard(GUARDS_E, EVENTS_E, STATES_E)]") == false) return;
			const auto& state = m_States.find(p_State);
			if (state == m_States.end())
			{
				LogIssue<"[fsm::AddGuard(GUARDS_E, EVENTS_E, STATES_E)] Unknown state [%^]">(toIntegral(p_State));
			}
			else
			{
				const auto& event = m_Events.find(p_Event);
				if (event == m_Events.end())
				{
					LogIssue<"[fsm::AddGuard(GUARDS_E, EVENTS_E, STATES_E)] Unknown event [%^]">(toIntegral(p_Event));
				}
				else
				{
					const auto& guard = m_Guards.find(p_Guard);
					if (guard == m_Guards.end())
					{
						LogIssue<"[fsm::AddGuard(GUARDS_E, EVENTS_E, STATES_E)] Unknown guard [%^]">(toIntegral(p_Guard));
					}
					else
					{
						const auto& stateEvent = state->second.Events.find(p_Event);
						if (stateEvent == state->second.Events.end())
						{
							const auto& eventCopy = state->second.Events.insert({ event->first, event->second });
							eventCopy.first->second.Guards.push_back(&guard->second);
						}
						else
						{
							const auto& eventGuard = std::find_if(stateEvent->second.Guards.begin(), stateEvent->second.Guards.end(), [p_Guard](fsm_guard_data* guard) { return guard->Id == p_Guard; });
							if (eventGuard == stateEvent->second.Guards.end()) {
								stateEvent->second.Guards.push_back(&guard->second);
							}
							else {
								LogIssue<"[fsm::AddGuard(GUARDS_E, EVENTS_E, STATES_E)] Already contains the state [%^] with the event [%^] executing the guard [%^]">(
									toIntegral(p_State), toIntegral(p_Event), toIntegral(p_Guard));
							}
						}
					}
				}
			}
		}

		// Add timer to a state
		void AddTimer(TIMERS_E p_Timer, STATES_E p_State)
		{
			if (IsConfigurable("[fsm::AddTimer(TIMERS_E, STATES_E)]") == false) return;
			const auto& state = m_States.find(p_State);
			if (state == m_States.end())
			{
				LogIssue<"[fsm::AddTimer(TIMERS_E, STATES_E)] Unknown state [%^]">(toIntegral(p_State));
			}
			else
			{
				const auto& timer = m_Timers.find(p_Timer);
				if (timer == m_Timers.end())
				{
					LogIssue<"[fsm::AddTimer(TIMERS_E, STATES_E)] Unknown timer [%^]">(toIntegral(p_Timer));
				}
				else
				{
					const auto& stateTimer = std::find_if(state->second.Timers.begin(), state->second.Timers.end(), [p_Timer](fsm_timer_data* timer) { return timer->Id == p_Timer; });
					if (stateTimer == state->second.Timers.end()) {
						state->second.Timers.push_back(&timer->second);
					}
					else {
						LogIssue<"[fsm::AddTimer(TIMERS_E, STATES_E)] Already contains the timer [%^]">(toIntegral(p_Timer));
					}
				}
			}
		}

		// Add transition to a state
		void AddTransition(TRANSITIONS_E p_Transition, STATES_E p_State)
		{
			if (IsConfigurable("[fsm::AddTransition(TRANSITIONS_E, STATES_E)]") == false) return;
			const auto& state = m_States.find(p_State);
			if (state == m_States.end())
			{
				LogIssue<"[fsm::AddTransition(TRANSITIONS_E, STATES_E)] Unknown state [%^]">(toIntegral(p_State));
			}
			else
			{
				const auto& transition = m_Transitions.find(p_Transition);
				if (transition == m_Transitions.end())
				{
					LogIssue<"[fsm::AddTransition(TRANSITIONS_E, STATES_E)] Unknown transition [%^]">(toIntegral(p_Transition));
				}
				else
				{
					const auto& stateTransition = std::find_if(state->second.Transitions.begin(), state->second.Transitions.end(), [p_Transition](fsm_transition_data* transition) { return transition->Id == p_Transition; });
					if (stateTransition == state->second.Transitions.end()) {
						state->second.Transitions.push_back(&transition->second);
					}
					else {
						LogIssue<"[fsm::AddTransition(TRANSITIONS_E, STATES_E)] Already contains the transition [%^]">(toIntegral(p_Transition));
					}
				}
			}
		}

		// Add transition to a timer
		void AddTransition(TRANSITIONS_E p_Transition, TIMERS_E p_Timer) {
			if (IsConfigurable("[fsm::AddTransition(TRANSITIONS_E, TIMERS_E)]") == false) return;
			const auto& timer = m_Timers.find(p_Timer);
			if (timer == m_Timers.end())
			{
				LogIssue<"[fsm::AddTransition(TRANSITIONS_E, TIMERS_E)] Unknown timer [%^]">(toIntegral(p_Timer));
			}
			else
			{
				const auto& transition = m_Transitions.find(p_Transition);
				if (transition == m_Transitions.end())
				{
					LogIssue<"[fsm::AddTransition(TRANSITIONS_E, TIMERS_E)] Unknown transition [%^]">(toIntegral(p_Transition));
				}
				else
				{
					const auto& timerTransition = std::find_if(timer->second.Transitions.begin(), timer->second.Transitions.end(), [p_Transition](fsm_transition_data* transition) { return transition->Id == p_Transition; });
					if (timerTransition == timer->second.Transitions.end()) {
						timer->second.Transitions.push_back(&transition->second);
					}
					else {
						LogIssue<"[fsm::AddTransition(TRANSITIONS_E, TIMERS_E)] The timer [%^] already executes the transition [%^]">(
							toIntegral(p_Timer), toIntegral(p_Transition));
					}
				}
			}
		}

		// Add transition to an event in a state
		void AddTransition(TRANSITIONS_E p_Transition, EVENTS_E p_Event, STATES_E p_State)
		{
			if (IsConfigurable("[fsm::AddTransition(TRANSITIONS_E, EVENTS_E, STATES_E)]") == false) return;
			const auto& state = m_States.find(p_State);
			if (state == m_States.end())
			{
				LogIssue<"[fsm::AddTransition(TRANSITIONS_E, EVENTS_E, STATES_E)] Unknown state [%^]">(toIntegral(p_State));
			}
			else
			{
				const auto& event = m_Events.find(p_Event);
				if (event == m_Events.end())
				{
					LogIssue<"[fsm::AddTransition(TRANSITIONS_E, EVENTS_E, STATES_E)] Unknown event [%^]">(toIntegral(p_Event));
				}
				else
				{
					const auto& transition = m_Transitions.find(p_Transition);
					if (transition == m_Transitions.end())
					{
						LogIssue<"[fsm::AddTransition(TRANSITIONS_E, EVENTS_E, STATES_E)] Unknown transition [%^]">(toIntegral(p_Transition));
					}
					else
					{
						const auto& stateEvent = state->second.Events.find(p_Event);
						if (stateEvent == state->second.Events.end())
						{
							const auto& eventCopy = state->second.Events.insert({ event->first, event->second });
							eventCopy.first->second.Transitions.push_back(&transition->second);
						}
						else
						{
							const auto& eventTransition = std::find_if(stateEvent->second.Transitions.begin(), stateEvent->second.Transitions.end(), [p_Transition](fsm_transition_data* transition) { return transition->Id == p_Transition; });
							if (eventTransition == stateEvent->second.Transitions.end()) {
								stateEvent->second.Transitions.push_back(&transition->second);
							}
							else {
								LogIssue<"[fsm::AddTransition(TRANSITIONS_E, EVENTS_E, STATES_E)] Already contains the state [%^] with the event [%^] executing the transition [%^]">(
									toIntegral(p_State), toIntegral(p_Event), toIntegral(p_Transition));
							}
						}
					}

				}

			}
		}

		void AddEntryAction(ACTIONS_E p_Action, STATES_E p_State)
		{
			if (IsConfigurable("[fsm::AddEntryAction(ACTIONS_E, STATES_E)]") == false) return;
			const auto& state = m_States.find(p_State);
			if (state == m_States.end())
			{
				LogIssue<"[fsm::AddEntryAction(ACTIONS_E, STATES_E)] Unknown state [%^]">(toIntegral(p_State));
			}
			else
			{
				const auto& action = m_Actions.find(p_Action);
				if (action == m_Actions.end())
				{
					LogIssue<"[fsm::AddEntryAction(ACTIONS_E, STATES_E)] Unknown action [%^]">(toIntegral(p_Action));
				}
				else
				{
					const auto& stateEntryAction = std::find_if(state->second.EntryActions.begin(), state->second.EntryActions.end(), [p_Action](fsm_action_data* action) { return action->Id == p_Action; });
					if (stateEntryAction == state->second.EntryActions.end()) {
						state->second.EntryActions.push_back(&action->second);
					}
					else {
						LogIssue<"[fsm::AddEntryAction(ACTIONS_E, STATES_E)] Already contains the state [%^] with the entry action [%^]">(
							toIntegral(p_State), toIntegral(p_Action));
					}
				}
			}
		}

		void AddPeriodicAction(ACTIONS_E p_Action, STATES_E p_State)
		{
			if (IsConfigurable("[fsm::AddPeriodicAction(ACTIONS_E, STATES_E)]") == false) return;
			const auto& state = m_States.find(p_State);
			if (state == m_States.end())
			{
				LogIssue<"[fsm::AddPeriodicAction(ACTIONS_E, STATES_E)] Unknown state [%^]">(toIntegral(p_State));
			}
			else
			{
				const auto& action = m_Actions.find(p_Action);
				if (action == m_Actions.end())
				{
					LogIssue<"[fsm::AddPeriodicAction(ACTIONS_E, STATES_E)] Unknown action [%^]">(toIntegral(p_Action));
				}
				else
				{
					const auto& statePeriodicAction = std::find_if(state->second.PeriodicActions.begin(), state->second.PeriodicActions.end(), [p_Action](fsm_action_data* action) { return action->Id == p_Action; });
					if (statePeriodicAction == state->second.PeriodicActions.end()) {
						state->second.PeriodicActions.push_back(&action->second);
					}
					else {
						LogIssue<"[fsm::AddPeriodicAction(ACTIONS_E, STATES_E)] Already contains the state [%^] with the periodic action [%^]">(
							toIntegral(p_State), toIntegral(p_Action));
					}
				}
			}
		}

		void AddExitAction(ACTIONS_E p_Action, STATES_E p_State)
		{
			if (IsConfigurable("[fsm::AddExitAction(ACTIONS_E, STATES_E)]") == false) return;
			const auto& state = m_States.find(p_State);
			if (state == m_States.end())
			{
				LogIssue<"[fsm::AddExitAction(ACTIONS_E, STATES_E)] Unknown state [%^]">(toIntegral(p_State));
			}
			else
			{
				const auto& action = m_Actions.find(p_Action);
				if (action == m_Actions.end())
				{
					LogIssue<"[fsm::AddExitAction(ACTIONS_E, STATES_E)] Unknown action [%^]">(toIntegral(p_Action));
				}
				else
				{
					const auto& stateExitAction = std::find_if(state->second.ExitActions.begin(), state->second.ExitActions.end(), [p_Action](fsm_action_data* action) { return action->Id == p_Action; });
					if (stateExitAction == state->second.ExitActions.end()) {
						state->second.ExitActions.push_back(&action->second);
					}
					else {
						LogIssue<"[fsm::AddExitAction(ACTIONS_E, STATES_E)] Already contains the state [%^] with the exit action [%^]">(
							toIntegral(p_State), toIntegral(p_Action));
					}
				}
			}
		}

		// Checks the definition; Freeze runs it once, when the first instance runs.
		void Validate() const
		{
			// Initial state must exist
			const auto initial = m_States.find(m_InitialState);
			if (initial == m_States.end())
			{
				LogIssue<"[fsm::Validate()] Unknown state [%^]">(toIntegral(m_InitialState));
			}
			else {

				// Validate transition targets
				for (const auto& [stateId, state] : m_States)
				{
					for (const auto& transition : state.Transitions)
					{
						if (m_States.find(transition->State) == m_States.end())
						{
							LogIssue<"[fsm::Validate()] Invalid transition target from state [%^]">(toIntegral(stateId));
						}
					}

					for (const auto& timer : state.Timers)
					{
						for (const auto& transition : timer->Transitions)
						{
							if (m_States.find(transition->State) == m_States.end())
							{
								LogIssue<"[fsm::Validate()] Invalid timer transition target. state=%^, timer=%^">(toIntegral(stateId), toIntegral(timer->Id));
							}
						}
					}

					for (const auto& [eventId, event] : state.Events)
					{
						for (const auto& transition : event.Transitions)
						{
							if (m_States.find(transition->State) == m_States.end())
							{
								LogIssue<"[fsm::Validate()] Invalid event transition target. state=%^, event=%^">(toIntegral(stateId), toIntegral(eventId));
							}
						}
					}
				}
			}
		}

	private:
		// ===============================================================================================================================

		// FSM guard, action, transition, timer, event and state data. What changes while a machine runs (the current state,
		// the timers, the last guard results) belongs to each instance, which finds its timers and guards by Index.
		struct fsm_guard_data
		{
			GUARDS_E Id;
			uint32_t Index;

			GuardFct Fct;

			std::string Name;
		};

		struct fsm_action_data
		{
			ACTIONS_E Id;
			std::string Name;
			ActionFct Fct;

			std::vector<fsm_guard_data*> Guards{};
		};

		struct fsm_state_data;

		struct fsm_transition_data
		{
			TRANSITIONS_E Id;
			std::string Name;
			STATES_E State;

			std::vector<fsm_guard_data*> Guards{};
			std::vector<fsm_action_data*> Actions{};
			std::set<ACTIONS_E> UActions{};

			// Resolved by Freeze; null when the state is unknown.
			mutable const fsm_state_data* Target = nullptr;
		};

		struct fsm_timer_data
		{
			TIMERS_E Id;
			uint32_t Index;
			std::string Name;
			std::chrono::nanoseconds Duration;

			std::vector<fsm_guard_data*> Guards{};
			std::vector<fsm_action_data*> Actions{};
			std::vector<fsm_transition_data*> Transitions{};
		};

		struct fsm_event_data
		{
			EVENTS_E Id;
			std::string Name;

			std::vector<fsm_guard_data*> Guards{};
			std::vector<fsm_action_data*> Actions{};
			std::vector<fsm_transition_data*> Transitions{};
		};

		struct fsm_state_data
		{
			STATES_E Id;
			std::string Name;

			std::map<EVENTS_E, fsm_event_data> Events{};
			std::vector<fsm_timer_data*> Timers{};

			std::vector<fsm_action_data*> EntryActions{};
			std::vector<fsm_action_data*> PeriodicActions{};
			std::vector<fsm_action_data*> ExitActions{};

			std::vector<fsm_transition_data*> Transitions{};

			// Built by Freeze when the event values are small: the handled events indexed by value, null when not handled.
			mutable std::vector<const fsm_event_data*> EventTable{};
		};

		// ================================================================================================================================

		template<typename T>
		static uint64_t toIntegral(T value)
		{
			static_assert(std::is_enum_v<T>, "Enum required.");
			return static_cast<uint64_t>(value);
		}

		static std::string GuardStateToString(GUARD_STATE_E p_State)
		{
			switch (p_State)
			{
				case GUARD_STATE_E::OPENED:
					return "OPENED";
				case GUARD_STATE_E::CLOSED:
					return "CLOSED";
				default:
					return "UNKNOWN";
			}
		}

		static std::string TimerStateToString(TIMER_STATE_E p_State)
		{
			switch (p_State)
			{
				case TIMER_STATE_E::CREATED:
					return "CREATED";
				case TIMER_STATE_E::RUNNING:
					return "RUNNING";
				case TIMER_STATE_E::STOPPED:
					return "STOPPED";
				case TIMER_STATE_E::ELAPSED:
					return "ELAPSED";
				default:
					return "UNKNOWN";
			}
		}

		// Validates once, then makes the definition read-only. Instances on several threads may call it together.
		void Freeze() const
		{
			std::call_once(m_FreezeOnce, [this] {
				Validate();
				BuildLookups();
				m_IsFrozen.store(true, std::memory_order_release);
			});
		}

		// Spares the running instances the map searches: transition targets become pointers and, when every event value is
		// below DenseEventLimit, each state gets a table of its events indexed by value. Larger values keep the map search.
		static constexpr uint64_t DenseEventLimit = 256;

		void BuildLookups() const
		{
			for (const auto& [transitionId, transition] : m_Transitions)
			{
				transition.Target = FindState(transition.State);
			}

			uint64_t eventCount = 0;
			for (const auto& [eventId, event] : m_Events)
			{
				if (toIntegral(eventId) >= DenseEventLimit)
				{
					return;
				}
				eventCount = std::max(eventCount, toIntegral(eventId) + 1);
			}

			m_KnownEvents.assign(eventCount, false);
			for (const auto& [eventId, event] : m_Events)
			{
				m_KnownEvents[toIntegral(eventId)] = true;
			}
			for (const auto& [stateId, state] : m_States)
			{
				state.EventTable.assign(eventCount, nullptr);
				for (const auto& [eventId, event] : state.Events)
				{
					state.EventTable[toIntegral(eventId)] = &event;
				}
			}
			m_HasEventTables = true;
		}

		const fsm_state_data* FindState(STATES_E p_State) const
		{
			const auto state = m_States.find(p_State);
			return state == m_States.end() ? nullptr : &state->second;
		}

		const fsm_event_data* FindEvent(const fsm_state_data& p_State, EVENTS_E p_Event) const
		{
			if (m_HasEventTables == true)
			{
				const uint64_t index = toIntegral(p_Event);
				return index < p_State.EventTable.size() ? p_State.EventTable[index] : nullptr;
			}
			const auto event = p_State.Events.find(p_Event);
			return event == p_State.Events.end() ? nullptr : &event->second;
		}

		bool IsKnownEvent(EVENTS_E p_Event) const
		{
			if (m_HasEventTables == true)
			{
				const uint64_t index = toIntegral(p_Event);
				return index < m_KnownEvents.size() && m_KnownEvents[index] == true;
			}
			return m_Events.find(p_Event) != m_Events.end();
		}

		bool IsConfigurable(const char* p_Caller)
		{
			if (IsFrozen() == true)
			{
				LogIssue<"%^ The definition is used by an instance and can no longer change">(p_Caller);
				return false;
			}
			return true;
		}

		template<nv::FormatLiteral FORMAT, typename... ARGUMENTS>
		void LogIssue(const ARGUMENTS&... p_Arguments) const
		{
			nv::string message = MakeLogMessage<FORMAT>(p_Arguments...);
			WriteToSink(nv::LogLevel::Issue, message);
			const std::scoped_lock lock(m_LogMutex);
			m_LogIssues.push_back(std::move(message));
			m_IsFunctional.store(false, std::memory_order_release);
		}

		template<nv::FormatLiteral FORMAT, typename... ARGUMENTS>
		void LogWarning(const ARGUMENTS&... p_Arguments) const
		{
			nv::string message = MakeLogMessage<FORMAT>(p_Arguments...);
			WriteToSink(nv::LogLevel::Warning, message);
			const std::scoped_lock lock(m_LogMutex);
			m_LogWarnings.push_back(std::move(message));
		}

		void WriteToSink(nv::LogLevel p_Level, std::string_view p_Text) const
		{
			if (nv::log_sink* const sink = m_LogSink.load(std::memory_order_acquire)) sink->Write({ p_Level, nv::log_clock::now(), "fsm", p_Text });
		}

		template<nv::FormatLiteral FORMAT, typename... ARGUMENTS>
		nv::string MakeLogMessage(const ARGUMENTS&... p_Arguments) const
		{
			nv::string message = nv::string::Format<"[%^] ">(m_Name);
			message.AppendFormat<FORMAT>(p_Arguments...);
			return message;
		}

		// ================================================================================================================================

		std::string m_Name;
		STATES_E m_InitialState;

		// Logging stays possible on a frozen definition, which instances only see as const.
		mutable std::atomic<bool> m_IsFunctional{ true };
		mutable std::atomic<bool> m_IsFrozen{ false };
		mutable std::once_flag m_FreezeOnce;

		mutable std::mutex m_LogMutex;
		mutable std::vector<nv::string> m_LogIssues;
		mutable std::vector<nv::string> m_LogWarnings;
		std::atomic<nv::log_sink*> m_LogSink{ nullptr };

		// Built by Freeze, see BuildLookups.
		mutable bool m_HasEventTables = false;
		mutable std::vector<bool> m_KnownEvents;

		uint32_t m_GuardCount = 0;
		uint32_t m_TimerCount = 0;

		std::map<ACTIONS_E, fsm_action_data> m_Actions;
		std::map<GUARDS_E, fsm_guard_data> m_Guards;
		std::map<TRANSITIONS_E, fsm_transition_data> m_Transitions;
		std::map<EVENTS_E, fsm_event_data> m_Events;
		std::map<TIMERS_E, fsm_timer_data> m_Timers;
		std::map<STATES_E, fsm_state_data> m_States;
	};
	// One machine running a shared fsm_definition on its own context; both must outlive it. p_InstanceId tells instances
	// apart in their logs and graphs, next to the definition name. On its first run, an instance freezes the definition and
	// allocates its timers and guard results; it then allocates only to log an issue.
	//
	// LOCK_T (default fsm_no_lock) protects an instance shared by several threads, e.g. nv::mutex or std::mutex: Initialize,
	// Invoke, CyclicRoutine, GenerateGraph and the getters hold it, actions included, so one thread at a time drives the
	// instance. Keep actions short, as other threads wait for them. Instances of one definition need no common lock.
	template<typename CONTEXT_S, typename INFO_S, typename STATES_E, typename EVENTS_E, typename TIMERS_E, typename TRANSITIONS_E, typename GUARDS_E, typename ACTIONS_E, typename LOCK_T>
	class fsm_instance {
		template<typename GRAPH_CONTEXT_S, typename GRAPH_INFO_S, typename GRAPH_STATES_E, typename GRAPH_EVENTS_E, typename GRAPH_TIMERS_E, typename GRAPH_TRANSITIONS_E, typename GRAPH_GUARDS_E, typename GRAPH_ACTIONS_E, typename GRAPH_LOCK_T>
		friend void DefaultFsmGraphGenerator(const fsm_instance<GRAPH_CONTEXT_S, GRAPH_INFO_S, GRAPH_STATES_E, GRAPH_EVENTS_E, GRAPH_TIMERS_E, GRAPH_TRANSITIONS_E, GRAPH_GUARDS_E, GRAPH_ACTIONS_E, GRAPH_LOCK_T>& p_Fsm, std::ofstream& p_OutputFile);
	public:
		using definition_t = fsm_definition<CONTEXT_S, INFO_S, STATES_E, EVENTS_E, TIMERS_E, TRANSITIONS_E, GUARDS_E, ACTIONS_E>;
		using GUARD_STATE_E = typename definition_t::GUARD_STATE_E;
		using TIMER_STATE_E = typename definition_t::TIMER_STATE_E;

		fsm_instance(const definition_t& p_Definition, CONTEXT_S& p_Context, uint32_t p_InstanceId = 0)
			: m_Definition(p_Definition), m_Context(p_Context), m_InstanceId(p_InstanceId), m_CurrentState(p_Definition.GetInitialState())
		{
			m_GraphGeneratorFct = &DefaultFsmGraphGenerator<CONTEXT_S, INFO_S, STATES_E, EVENTS_E, TIMERS_E, TRANSITIONS_E, GUARDS_E, ACTIONS_E, LOCK_T>;
		}

		fsm_instance(const fsm_instance&) = delete;
		fsm_instance& operator=(const fsm_instance&) = delete;

		// ================================================================================================================================

		const definition_t& GetDefinition() const { return m_Definition; }
		uint32_t GetInstanceId() const { return m_InstanceId; }

		STATES_E GetCurrentState() {
			const exclusive_scope exclusive{ *this };
			return m_CurrentState;
		}

		// False after an issue in this instance or in its definition: the instance then refuses to run.
		bool IsFunctional() {
			const exclusive_scope exclusive{ *this };
			return IsRunnable();
		}

		// The counts include the definition's, which every instance shares.
		size_t GetWarningsCount() {
			const exclusive_scope exclusive{ *this };
			return m_LogWarnings.size() + m_Definition.GetWarningsCount();
		}

		size_t GetIssuesCount() {
			const exclusive_scope exclusive{ *this };
			return m_LogIssues.size() + m_Definition.GetIssuesCount();
		}

		void SetGraphGenerator(const std::filesystem::path& p_GraphOutputPath) {
			const exclusive_scope exclusive{ *this };
			m_GraphOutputPath = p_GraphOutputPath;
		}

		void SetGraphGenerator(const std::filesystem::path& p_GraphOutputPath, FsmGraphFct<CONTEXT_S, INFO_S, STATES_E, EVENTS_E, TIMERS_E, TRANSITIONS_E, GUARDS_E, ACTIONS_E, LOCK_T>* p_GraphGeneratorFct) {
			const exclusive_scope exclusive{ *this };
			m_GraphOutputPath = p_GraphOutputPath;
			m_GraphGeneratorFct = p_GraphGeneratorFct;
		}

		// ================================================================================================================================

		bool Initialize() {
			static_assert(std::is_default_constructible_v<INFO_S>, "INFO_S must be default-constructible when using fsm::Initialize()");

			if (BeginProcessing("[fsm::Initialize()]") == false)
			{
				return false;
			}
			const processing_scope processing{ *this };

			if (IsRunnable() == true) {
				const auto& newState = m_Definition.m_States.find(m_Definition.m_InitialState);
				EnterState(INFO_S(), newState->second);
			}

			return IsRunnable();
		}

		// Returns false when the event is not handled in the current state: it is then ignored, since events such as a late
		// network packet can arrive in any state. An event never created with CreateEvent is an issue.
		bool Invoke(EVENTS_E p_Event, const INFO_S& p_Info)
		{
			if (BeginProcessing("[fsm::Invoke(EVENTS_E, INFO_S)]") == false)
			{
				return false;
			}
			const processing_scope processing{ *this };

			if (IsRunnable() == false)
			{
				return false;
			}

			if (m_CurrentStateData == nullptr)
			{
				LogIssue<"[fsm::Invoke(EventsE, INFO_S)] Unknown state [%^]">(toIntegral(m_CurrentState));
				return false;
			}
			const fsm_state_data& state = *m_CurrentStateData;

			const auto* const event = m_Definition.FindEvent(state, p_Event);
			if (event == nullptr)
			{
				if (m_Definition.IsKnownEvent(p_Event) == false)
				{
					LogIssue<"[fsm::Invoke(EVENTS_E, INFO_S)] Unknown event [%^]">(toIntegral(p_Event));
				}
				return false;
			}

			if (ComputeGuardsState(p_Info, state.Id, event->Guards) == GUARD_STATE_E::OPENED)
			{
				for (const auto& action : event->Actions)
				{
					RunAction(p_Info, state.Id, *action, "[fsm::Invoke(EVENTS_E, INFO_S)]");
				}

				const fsm_transition_data* transitionToPerform = nullptr;

				if (m_IsFunctional == true) {
					for (const auto& transition : event->Transitions)
					{
						if (ComputeGuardsState(p_Info, state.Id, transition->Guards) == GUARD_STATE_E::OPENED)
						{
							if (transitionToPerform == nullptr)
							{
								transitionToPerform = transition;
							}
							else
							{
								LogIssue<"[fsm::Invoke(EVENTS_E, INFO_S)] Multiple transitions reached from the event [%^]. First transition was [%^], refusing transition [%^]">(
									toIntegral(event->Id), toIntegral(transitionToPerform->Id), toIntegral(transition->Id));

								break;
							}
						}
					}
				}

				if (m_IsFunctional == true && transitionToPerform != nullptr)
				{
					PerformTransition(p_Info, *transitionToPerform, state);
				}
			}

			return true;
		}

		void CyclicRoutine()
		{
			static_assert(std::is_default_constructible_v<INFO_S>, "INFO_S must be default-constructible when using fsm::CyclicRoutine()");

			const INFO_S Info = {};
			CyclicRoutine(Info);
		}

		void CyclicRoutine(const INFO_S& p_Info)
		{
			if (BeginProcessing("[fsm::CyclicRoutine()]") == false)
			{
				return;
			}
			const processing_scope processing{ *this };

			if (IsRunnable() == false)
			{
				return;
			}

			if (m_CurrentStateData == nullptr)
			{
				LogIssue<"[fsm::CyclicRoutine()] Unknown state [%^]">(toIntegral(m_CurrentState));
				return;
			}
			const fsm_state_data& state = *m_CurrentStateData;

			for (const auto& action : state.PeriodicActions)
			{
				RunAction(p_Info, state.Id, *action, "[fsm::CyclicRoutine()]");
			}

			const fsm_transition_data* transitionToPerform = nullptr;

			for (const auto& timer : state.Timers)
			{
				if (ComputeTimerState(*timer) == TIMER_STATE_E::CONSUMED)
				{
					m_Timers[timer->Index].State = TIMER_STATE_E::ELAPSED;

					if (ComputeGuardsState(p_Info, state.Id, timer->Guards) == GUARD_STATE_E::OPENED)
					{
						if (transitionToPerform == nullptr)
						{
							for (const auto& action : timer->Actions)
							{
								RunAction(p_Info, state.Id, *action, "[fsm::CyclicRoutine()]");
							}

							for (const auto& transition : timer->Transitions)
							{
								if (ComputeGuardsState(p_Info, state.Id, transition->Guards) == GUARD_STATE_E::OPENED)
								{
									if (transitionToPerform == nullptr)
									{
										transitionToPerform = transition;
									}
									else
									{
										LogIssue<"[fsm::CyclicRoutine()] Multiple transitions reached from the timer [%^]. First transition was [%^], refusing transition [%^]">(
											toIntegral(timer->Id), toIntegral(transitionToPerform->Id), toIntegral(transition->Id));
									}
								}
							}
						}
						else
						{
							LogIssue<"[fsm::CyclicRoutine()] Multiple transitions reached from different timers.">();
						}
					}
				}
			}

			// Check for transitions from the state itself if no transition has been selected yet
			// Timers have priority over state transitions, so only check state transitions if no timer transition is selected
			if (m_IsFunctional == true && transitionToPerform == nullptr)
			{
				for (const auto& transition : state.Transitions)
				{
					if (ComputeGuardsState(p_Info, state.Id, transition->Guards) == GUARD_STATE_E::OPENED)
					{
						if (transitionToPerform == nullptr)
						{
							transitionToPerform = transition;
						}
						else
						{
							LogIssue<"[fsm::CyclicRoutine()] Multiple transitions reached from the state [%^]. First transition was [%^], refusing transition [%^]">(
								toIntegral(state.Id), toIntegral(transitionToPerform->Id), toIntegral(transition->Id));
						}
					}
				}
			}

			if (m_IsFunctional == true && transitionToPerform != nullptr)
			{
				PerformTransition(p_Info, *transitionToPerform, state);
			}
		}

		void GenerateGraph() {
			const exclusive_scope exclusive{ *this };

			if (m_GraphOutputPath.empty() == true)
			{
				LogWarning<"[fsm::GenerateGraph()] Output path is empty.">();
				return;
			}

			if (!std::filesystem::exists(m_GraphOutputPath))
			{
				std::filesystem::create_directories(m_GraphOutputPath);
			}

			std::ofstream outputFilePath(m_GraphOutputPath / nv::string::Format<"%^_%^.dot">(m_Definition.m_Name, m_InstanceId).View());
			if (outputFilePath.is_open() == true)
			{
				// Use the graph generator function to generate the graph representation of the FSM and write it to the output file
				m_GraphGeneratorFct(*this, outputFilePath);
			}
		}
	private:
		using fsm_guard_data = typename definition_t::fsm_guard_data;
		using fsm_action_data = typename definition_t::fsm_action_data;
		using fsm_transition_data = typename definition_t::fsm_transition_data;
		using fsm_timer_data = typename definition_t::fsm_timer_data;
		using fsm_state_data = typename definition_t::fsm_state_data;

		struct timer_runtime
		{
			std::chrono::nanoseconds StartAt = std::chrono::nanoseconds::zero();
			std::chrono::nanoseconds StopAt = std::chrono::nanoseconds::zero();
			TIMER_STATE_E State = TIMER_STATE_E::CREATED;
		};

		// ================================================================================================================================

		template<typename T>
		static uint64_t toIntegral(T value) { return definition_t::toIntegral(value); }
		static std::string GuardStateToString(GUARD_STATE_E p_State) { return definition_t::GuardStateToString(p_State); }
		static std::string TimerStateToString(TIMER_STATE_E p_State) { return definition_t::TimerStateToString(p_State); }

		// The last result of a guard and the state of a timer in this instance, for the graph.
		GUARD_STATE_E GuardState(const fsm_guard_data& p_Guard) const {
			return p_Guard.Index < m_GuardStates.size() ? m_GuardStates[p_Guard.Index] : GUARD_STATE_E::CLOSED;
		}

		TIMER_STATE_E TimerState(const fsm_timer_data& p_Timer) const {
			return p_Timer.Index < m_Timers.size() ? m_Timers[p_Timer.Index].State : TIMER_STATE_E::CREATED;
		}

		bool IsRunnable() const { return m_IsFunctional == true && m_Definition.IsFunctional() == true; }

		void RunAction(const INFO_S& p_Info, const STATES_E p_State, const fsm_action_data& p_Action, const char* p_Caller)
		{
			if (ComputeGuardsState(p_Info, p_State, p_Action.Guards) == GUARD_STATE_E::OPENED)
			{
				try {
					p_Action.Fct(m_Context, p_Info, p_State, p_Action.Id);
				}
				catch (const std::exception& e) {
					LogIssue<"%^ Exception caught during action execution: %^">(p_Caller, e.what());
				}
				catch (...) {
					LogIssue<"%^ Unknown exception caught during action execution.">(p_Caller);
				}
			}
		}

		GUARD_STATE_E ComputeGuardsState(const INFO_S& p_Info, const STATES_E p_State, const std::vector<fsm_guard_data*>& p_Guards)
		{
			GUARD_STATE_E guardState = GUARD_STATE_E::OPENED;
			for (const auto& guard : p_Guards)
			{
				GUARD_STATE_E& result = m_GuardStates[guard->Index];
				try {
					result = guard->Fct(m_Context, p_Info, p_State, guard->Id);
				}
				catch (const std::exception& e) {
					result = GUARD_STATE_E::CLOSED;
					LogIssue<"[fsm::ComputeGuardsState(INFO_S, STATES_E, fsm_state_data)] Exception caught during action execution: %^">(e.what());
				}
				catch (...) {
					result = GUARD_STATE_E::CLOSED;
					LogIssue<"[fsm::ComputeGuardsState(INFO_S, STATES_E, fsm_state_data)] Unknown exception caught during action execution.">();
				}

				if (result == GUARD_STATE_E::CLOSED)
				{
					guardState = GUARD_STATE_E::CLOSED;
					break;
				}
			}
			return guardState;
		}

		TIMER_STATE_E ComputeTimerState(const fsm_timer_data& p_Timer) const
		{
			const timer_runtime& timer = m_Timers[p_Timer.Index];
			if ((timer.State == TIMER_STATE_E::RUNNING) && (timer.StartAt + p_Timer.Duration <= std::chrono::steady_clock::now().time_since_epoch()))
			{
				return TIMER_STATE_E::CONSUMED;
			}
			return timer.State;
		}

		void EnterState(const INFO_S& p_Info, const fsm_state_data& p_CurrentState)
		{
			if (m_IsFunctional == false) {
				return;
			}

			for (const auto& timer : p_CurrentState.Timers)
			{
				StartTimer(m_Timers[timer->Index]);
			}

			for (const auto& action : p_CurrentState.EntryActions)
			{
				RunAction(p_Info, p_CurrentState.Id, *action, "[fsm::EnterState(INFO_S, fsm_state_data)]");
			}

			m_CurrentState = p_CurrentState.Id;
			m_CurrentStateData = &p_CurrentState;
		}

		void PerformTransition(const INFO_S& p_Info, const fsm_transition_data& p_Transition, const fsm_state_data& p_CurrentState)
		{
			if (m_IsFunctional == false) {
				return;
			}

			const fsm_state_data* const newState = p_Transition.Target;
			if (newState == nullptr)
			{
				LogIssue<"[fsm::PerformTransition(INFO_S, fsm_transition_data, fsm_state_data)] Couldn't find the state %^">(toIntegral(p_Transition.State));
			}
			else
			{
				for (const auto& action : p_CurrentState.ExitActions)
				{
					RunAction(p_Info, p_CurrentState.Id, *action, "[fsm::PerformTransition(INFO_S, fsm_transition_data, fsm_state_data)]");
				}

				if (m_IsFunctional == false) {
					return;
				}

				for (const auto& action : p_Transition.Actions)
				{
					RunAction(p_Info, p_CurrentState.Id, *action, "[fsm::PerformTransition(INFO_S, fsm_transition_data, fsm_state_data)]");
				}

				if (m_IsFunctional == false) {
					return;
				}

				EnterState(p_Info, *newState);
			}
		}

		static void StartTimer(timer_runtime& p_Timer)
		{
			p_Timer.StartAt = std::chrono::steady_clock::now().time_since_epoch();
			p_Timer.State = TIMER_STATE_E::RUNNING;
		}

		static void StopTimer(timer_runtime& p_Timer)
		{
			if (p_Timer.State == TIMER_STATE_E::RUNNING)
			{
				p_Timer.StopAt = std::chrono::steady_clock::now().time_since_epoch();
				p_Timer.State = TIMER_STATE_E::STOPPED;
			}
		}

		static void ContinueTimer(timer_runtime& p_Timer)
		{
			if (p_Timer.State == TIMER_STATE_E::STOPPED)
			{
				p_Timer.StartAt = std::chrono::steady_clock::now().time_since_epoch() - (p_Timer.StopAt - p_Timer.StartAt);
				p_Timer.State = TIMER_STATE_E::RUNNING;
			}
		}

		static void ResetTimer(timer_runtime& p_Timer)
		{
			p_Timer = timer_runtime{};
		}

		// Releases the instance when Initialize, Invoke or CyclicRoutine returns.
		struct processing_scope
		{
			fsm_instance& Fsm;
			~processing_scope()
			{
				Fsm.m_ProcessingThread.store(std::thread::id(), std::memory_order_relaxed);
				Fsm.m_Lock.unlock();
			}
		};

		// Holds the lock in the other public functions, unless the calling thread already holds it: an action may read the
		// counts or generate the graph.
		class exclusive_scope
		{
		public:
			explicit exclusive_scope(fsm_instance& p_Fsm)
				: Fsm(p_Fsm), IsLocking(p_Fsm.m_ProcessingThread.load(std::memory_order_relaxed) != std::this_thread::get_id())
			{
				if (IsLocking == true)
				{
					Fsm.m_Lock.lock();
				}
			}

			~exclusive_scope()
			{
				if (IsLocking == true)
				{
					Fsm.m_Lock.unlock();
				}
			}

			exclusive_scope(const exclusive_scope&) = delete;
			exclusive_scope& operator=(const exclusive_scope&) = delete;

		private:
			fsm_instance& Fsm;
			const bool IsLocking;
		};

		// Actions must not call Initialize, Invoke or CyclicRoutine: what an action finds out is acted upon by the guards of
		// the transitions that follow it. Only the thread running the actions can find its own id in m_ProcessingThread, and
		// it already holds the lock, so it can record the issue; locking again would deadlock.
		// The first run freezes the definition and sizes the timers and guard results to it.
		bool BeginProcessing(const char* p_Caller)
		{
			if (m_ProcessingThread.load(std::memory_order_relaxed) == std::this_thread::get_id())
			{
				LogIssue<"%^ Called from an action: actions must not drive the fsm, use guarded transitions instead">(p_Caller);
				return false;
			}
			m_Lock.lock();
			m_ProcessingThread.store(std::this_thread::get_id(), std::memory_order_relaxed);
			if (m_IsPrepared == false)
			{
				m_Definition.Freeze();
				m_Timers.resize(m_Definition.m_TimerCount);
				m_GuardStates.resize(m_Definition.m_GuardCount, GUARD_STATE_E::CLOSED);
				m_CurrentStateData = m_Definition.FindState(m_CurrentState);
				m_IsPrepared = true;
			}
			return true;
		}

		template<nv::FormatLiteral FORMAT, typename... ARGUMENTS>
		void LogIssue(const ARGUMENTS&... p_Arguments)
		{
			m_LogIssues.push_back(MakeLogMessage<FORMAT>(p_Arguments...));
			m_Definition.WriteToSink(nv::LogLevel::Issue, m_LogIssues.back());
			m_IsFunctional = false;
		}

		template<nv::FormatLiteral FORMAT, typename... ARGUMENTS>
		void LogWarning(const ARGUMENTS&... p_Arguments)
		{
			m_LogWarnings.push_back(MakeLogMessage<FORMAT>(p_Arguments...));
			m_Definition.WriteToSink(nv::LogLevel::Warning, m_LogWarnings.back());
		}

		template<nv::FormatLiteral FORMAT, typename... ARGUMENTS>
		nv::string MakeLogMessage(const ARGUMENTS&... p_Arguments) const
		{
			nv::string message = nv::string::Format<"[%^ #%^] ">(m_Definition.m_Name, m_InstanceId);
			message.AppendFormat<FORMAT>(p_Arguments...);
			return message;
		}

		// ================================================================================================================================

		const definition_t& m_Definition;
		CONTEXT_S& m_Context;
		const uint32_t m_InstanceId;
		STATES_E m_CurrentState;
		// m_CurrentState's data in the definition, null when the state is unknown.
		const fsm_state_data* m_CurrentStateData = nullptr;
		bool m_IsFunctional = true;
		bool m_IsPrepared = false;

		LOCK_T m_Lock;
		// The thread running Initialize, Invoke or CyclicRoutine; none otherwise.
		std::atomic<std::thread::id> m_ProcessingThread;

		std::vector<timer_runtime> m_Timers;
		std::vector<GUARD_STATE_E> m_GuardStates;

		std::vector<nv::string> m_LogIssues;
		std::vector<nv::string> m_LogWarnings;

		std::filesystem::path m_GraphOutputPath;
		FsmGraphFct<CONTEXT_S, INFO_S, STATES_E, EVENTS_E, TIMERS_E, TRANSITIONS_E, GUARDS_E, ACTIONS_E, LOCK_T>* m_GraphGeneratorFct;
	};

	// A definition with its own single instance: configure it with Create* and Add*, then run it. The counts and
	// IsFunctional cover both.
	template<typename CONTEXT_S, typename INFO_S, typename STATES_E, typename EVENTS_E, typename TIMERS_E, typename TRANSITIONS_E, typename GUARDS_E, typename ACTIONS_E, typename LOCK_T>
	class fsm : public fsm_definition<CONTEXT_S, INFO_S, STATES_E, EVENTS_E, TIMERS_E, TRANSITIONS_E, GUARDS_E, ACTIONS_E> {
	public:
		using definition_t = fsm_definition<CONTEXT_S, INFO_S, STATES_E, EVENTS_E, TIMERS_E, TRANSITIONS_E, GUARDS_E, ACTIONS_E>;
		using instance_t = fsm_instance<CONTEXT_S, INFO_S, STATES_E, EVENTS_E, TIMERS_E, TRANSITIONS_E, GUARDS_E, ACTIONS_E, LOCK_T>;

		fsm(const std::string& p_fsmName, const STATES_E p_InitialState, CONTEXT_S& p_Context)
			: definition_t(p_fsmName, p_InitialState), m_Instance(*this, p_Context)
		{
		}

		instance_t& GetInstance() { return m_Instance; }

		STATES_E GetCurrentState() { return m_Instance.GetCurrentState(); }
		bool IsFunctional() { return m_Instance.IsFunctional(); }
		size_t GetWarningsCount() { return m_Instance.GetWarningsCount(); }
		size_t GetIssuesCount() { return m_Instance.GetIssuesCount(); }

		void SetGraphGenerator(const std::filesystem::path& p_GraphOutputPath) { m_Instance.SetGraphGenerator(p_GraphOutputPath); }
		void SetGraphGenerator(const std::filesystem::path& p_GraphOutputPath, FsmGraphFct<CONTEXT_S, INFO_S, STATES_E, EVENTS_E, TIMERS_E, TRANSITIONS_E, GUARDS_E, ACTIONS_E, LOCK_T>* p_GraphGeneratorFct) {
			m_Instance.SetGraphGenerator(p_GraphOutputPath, p_GraphGeneratorFct);
		}

		bool Initialize() { return m_Instance.Initialize(); }
		bool Invoke(EVENTS_E p_Event, const INFO_S& p_Info) { return m_Instance.Invoke(p_Event, p_Info); }
		void CyclicRoutine() { m_Instance.CyclicRoutine(); }
		void CyclicRoutine(const INFO_S& p_Info) { m_Instance.CyclicRoutine(p_Info); }
		void GenerateGraph() { m_Instance.GenerateGraph(); }

	private:
		instance_t m_Instance;
	};
}