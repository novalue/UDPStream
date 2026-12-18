#pragma once

#include <string>
#include <atomic>
#include <thread>
#include <set>
#include <list>
#include <chrono>
#include <algorithm>
#include <functional>
#include <map>
#include <type_traits>
#include <filesystem>
#include <fstream>
#include <sstream>
#include <vector>

#include "enum.h"
#include "fsm_graph.h"

namespace core {

	// LOCK_T (default fsm_no_lock) protects an fsm shared by several threads, e.g. nv::mutex or std::mutex: Initialize,
	// Invoke, CyclicRoutine, GenerateGraph and the counts hold it, actions included, so one thread at a time drives the
	// fsm. Keep actions short, as other threads wait for them. Configure the fsm (Create*, Add*, Set*) before sharing it.
	template<typename CONTEXT_S, typename INFO_S, typename STATES_E, typename EVENTS_E, typename TIMERS_E, typename TRANSITIONS_E, typename GUARDS_E, typename ACTIONS_E, typename LOCK_T>
	class fsm {
		template<typename GRAPH_CONTEXT_S, typename GRAPH_INFO_S, typename GRAPH_STATES_E, typename GRAPH_EVENTS_E, typename GRAPH_TIMERS_E, typename GRAPH_TRANSITIONS_E, typename GRAPH_GUARDS_E, typename GRAPH_ACTIONS_E, typename GRAPH_LOCK_T>
		friend void DefaultFsmGraphGenerator(const fsm<GRAPH_CONTEXT_S, GRAPH_INFO_S, GRAPH_STATES_E, GRAPH_EVENTS_E, GRAPH_TIMERS_E, GRAPH_TRANSITIONS_E, GRAPH_GUARDS_E, GRAPH_ACTIONS_E, GRAPH_LOCK_T>& p_Fsm, std::ofstream& p_OutputFile);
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

		fsm(const std::string& p_fsmName, const STATES_E p_InitialState, CONTEXT_S& p_Context)
			: m_fsmData{ p_fsmName, p_InitialState, p_InitialState, p_Context, true }
		{
			m_GraphGeneratorFct = &DefaultFsmGraphGenerator<CONTEXT_S, INFO_S, STATES_E, EVENTS_E, TIMERS_E, TRANSITIONS_E, GUARDS_E, ACTIONS_E, LOCK_T>;
		}

		// ================================================================================================================================

		size_t GetWarningsCount() {
			const exclusive_scope exclusive{ *this };
			return m_fsmData.LogWarnings.size();
		}

		size_t GetIssuesCount() {
			const exclusive_scope exclusive{ *this };
			return m_fsmData.LogIssues.size();
		}

		void SetLogsPrinter(std::function<void(const std::string&)> p_LogsPrinter) {
			m_fsmData.LogsPrinter = p_LogsPrinter;
		}

		void SetGraphGenerator(const std::filesystem::path& p_GraphOutputPath) {
			m_GraphOutputPath = p_GraphOutputPath;
		}

		void SetGraphGenerator(const std::filesystem::path& p_GraphOutputPath, FsmGraphFct<CONTEXT_S, INFO_S, STATES_E, EVENTS_E, TIMERS_E, TRANSITIONS_E, GUARDS_E, ACTIONS_E, LOCK_T>* p_GraphGeneratorFct) {
			m_GraphOutputPath = p_GraphOutputPath;
			m_GraphGeneratorFct = p_GraphGeneratorFct;
		}

		// ================================================================================================================================

		void CreateAction(const ACTIONS_E p_Action, const std::string& p_ActionName, ActionFct p_ActionFct)
		{
			if (m_Actions.find(p_Action) == m_Actions.end())
			{
				m_Actions.insert(std::pair<ACTIONS_E, fsm_action_data>(p_Action, { p_Action, p_ActionName, p_ActionFct }));
			}
			else
			{
				LogWarning("Action " + p_ActionName + "(" + std::to_string(toIntegral(p_Action)) + ") already recorded");
			}
		}

		void CreateGuard(const GUARDS_E p_Guard, const std::string& p_GuardName, GuardFct p_GuardFct)
		{
			if (m_Guards.find(p_Guard) == m_Guards.end())
			{
				m_Guards.insert(std::pair<GUARDS_E, fsm_guard_data>(p_Guard, { p_Guard, GUARD_STATE_E::CLOSED, p_GuardFct, p_GuardName }));
			}
			else
			{
				LogWarning("Guard " + p_GuardName + "(" + std::to_string(toIntegral(p_Guard)) + ") already recorded");
			}
		}

		void CreateTransition(const TRANSITIONS_E p_Transition, const std::string& p_TransitionName, const STATES_E p_State)
		{
			if (m_Transitions.find(p_Transition) == m_Transitions.end())
			{
				m_Transitions.insert(std::pair<TRANSITIONS_E, fsm_transition_data>(p_Transition, { p_Transition, p_TransitionName, p_State }));
			}
			else
			{
				LogWarning("Transition " + p_TransitionName + "(" + std::to_string(toIntegral(p_Transition)) + ") already recorded");
			}
		}

		void CreateTimer(const TIMERS_E p_Timer, const std::string& p_TimerName, const std::chrono::nanoseconds& p_Duration)
		{
			if (m_Timers.find(p_Timer) == m_Timers.end())
			{
				m_Timers.insert(std::pair<TIMERS_E, fsm_timer_data>(p_Timer, { p_Timer, p_TimerName, p_Duration, std::chrono::nanoseconds::zero(), std::chrono::nanoseconds::zero(), TIMER_STATE_E::CREATED }));
			}
			else
			{
				LogWarning("Timer " + p_TimerName + "(" + std::to_string(toIntegral(p_Timer)) + ") already recorded");
			}
		}

		void CreateEvent(const EVENTS_E p_Event, const std::string& p_EventName)
		{
			if (m_Events.find(p_Event) == m_Events.end())
			{
				m_Events.insert(std::pair<EVENTS_E, fsm_event_data>(p_Event, { p_Event, p_EventName }));
			}
			else
			{
				LogWarning("Event " + p_EventName + "(" + std::to_string(toIntegral(p_Event)) + ") already recorded");
			}
		}

		void CreateState(const STATES_E p_State, const std::string& p_StateName)
		{
			if (m_States.find(p_State) == m_States.end())
			{
				m_States.insert(std::pair<STATES_E, fsm_state_data>(p_State, { p_State, p_StateName }));
			}
			else
			{
				LogWarning("State " + p_StateName + "(" + std::to_string(toIntegral(p_State)) + ") already recorded");
			}
		}

		// ================================================================================================================================

		// Add action to a timer
		void AddAction(ACTIONS_E p_Action, TIMERS_E p_Timer) {
			const auto& timer = m_Timers.find(p_Timer);
			if (timer == m_Timers.end())
			{
				LogIssue("[fsm::AddAction(ACTIONS_E, TIMERS_E)] Unknown timer [" + std::to_string(toIntegral(p_Timer)) + "]");
				return;
			}

			const auto& action = m_Actions.find(p_Action);
			if (action == m_Actions.end())
			{
				LogIssue("[fsm::AddAction(ACTIONS_E, TIMERS_E)] Unknown action [" + std::to_string(toIntegral(p_Action)) + "]");
				return;
			}

			const auto& timerAction = std::find_if(timer->second.Actions.begin(), timer->second.Actions.end(), [p_Action](fsm_action_data* action) { return action->Id == p_Action; });
			if (timerAction == timer->second.Actions.end()) {
				timer->second.Actions.push_back(&action->second);
			}
			else {
				LogIssue("[fsm::AddAction(ACTIONS_E, TIMERS_E)] The timer [" + std::to_string(toIntegral(p_Timer)) +
					"] already executes the action [" + std::to_string(toIntegral(p_Action)) + "]");
			}
		}

		// Add action to a transition
		void AddAction(ACTIONS_E p_Action, TRANSITIONS_E p_Transition)
		{
			const auto& transition = m_Transitions.find(p_Transition);
			if (transition == m_Transitions.end())
			{
				LogIssue("[fsm::AddAction(ACTIONS_E, TRANSITIONS_E)] Unknown transition [" + std::to_string(toIntegral(p_Transition)) + "]");
				return;
			}

			const auto& action = m_Actions.find(p_Action);
			if (action == m_Actions.end())
			{
				LogIssue("[fsm::AddAction(ACTIONS_E, TRANSITIONS_E)] Unknown action [" + std::to_string(toIntegral(p_Action)) + "]");
				return;
			}

			std::pair<std::set<ACTIONS_E>::iterator, bool> insertion = transition->second.UActions.insert(p_Action);
			if (insertion.second == false) {
				LogIssue("[fsm::AddAction(ACTIONS_E, TRANSITIONS_E)] The transition [" + std::to_string(toIntegral(p_Transition)) +
					"] already executes the action [" + std::to_string(toIntegral(p_Action)) + "]");
			}
			else {
				// NOTE: Add a check of the action existing on the transition
				transition->second.Actions.push_back(&action->second);
			}
		}

		// Add action to an event in a state
		void AddAction(ACTIONS_E p_Action, EVENTS_E p_Event, STATES_E p_State)
		{
			const auto& state = m_States.find(p_State);
			if (state == m_States.end())
			{
				LogIssue("[fsm::AddAction(ACTIONS_E, EVENTS_E, STATES_E)] Unknown state [" + std::to_string(toIntegral(p_State)) + "]");
				return;
			}

			const auto& event = m_Events.find(p_Event);
			if (event == m_Events.end())
			{
				LogIssue("[fsm::AddAction(ACTIONS_E, EVENTS_E, STATES_E)] Unknown event [" + std::to_string(toIntegral(p_Event)) + "]");
				return;
			}

			const auto& action = m_Actions.find(p_Action);
			if (action == m_Actions.end())
			{
				LogIssue("[fsm::AddAction(ACTIONS_E, EVENTS_E, STATES_E)] Unknown action [" + std::to_string(toIntegral(p_Action)) + "]");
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
					LogIssue("[fsm::AddAction(ACTIONS_E, EVENTS_E, STATES_E)] Already contains the state [" + std::to_string(toIntegral(p_State)) +
						"] with the event [" + std::to_string(toIntegral(p_Event)) + "] executing the action [" + std::to_string(toIntegral(p_Action)) + "]");
				}
			}
		}

		// Add guard to an action
		void AddGuard(GUARDS_E p_Guard, ACTIONS_E p_Action)
		{
			const auto& action = m_Actions.find(p_Action);
			if (action == m_Actions.end())
			{
				LogIssue("[fsm::AddGuard(GUARDS_E, ACTIONS_E)] Unknown action [" + std::to_string(toIntegral(p_Action)) + "]");
				return;
			}

			const auto& guard = m_Guards.find(p_Guard);
			if (guard == m_Guards.end())
			{
				LogIssue("[fsm::AddGuard(GUARDS_E, ACTIONS_E)] Unknown guard [" + std::to_string(toIntegral(p_Guard)) + "]");
				return;
			}

			const auto& actionGuard = std::find_if(action->second.Guards.begin(), action->second.Guards.end(), [p_Guard](fsm_guard_data* guard) { return guard->Id == p_Guard; });
			if (actionGuard == action->second.Guards.end()) {
				action->second.Guards.push_back(&guard->second);
			}
			else {
				LogIssue("[fsm::AddGuard(GUARDS_E, ACTIONS_E)] Already contains the guard [" + std::to_string(toIntegral(p_Guard)) +
					"] on the action [" + std::to_string(toIntegral(p_Action)) + "]");
			}
		}

		void AddEvent(EVENTS_E p_Event, STATES_E p_State)
		{
			const auto& state = m_States.find(p_State);
			if (state == m_States.end())
			{
				LogIssue("[fsm::AddEvent(EVENTS_E, STATES_E)] Unknown state [" + std::to_string(toIntegral(p_State)) + "]");
				return;
			}

			const auto& event = m_Events.find(p_Event);
			if (event == m_Events.end())
			{
				LogIssue("[fsm::AddEvent(EVENTS_E, STATES_E)] Unknown event [" + std::to_string(toIntegral(p_Event)) + "]");
				return;
			}

			const auto& stateEvent = state->second.Events.find(p_Event);
			if (stateEvent == state->second.Events.end())
			{
				const auto& eventCopy = state->second.Events.insert({ event->first, event->second });
			}
			else
			{
				LogIssue("[fsm::AddEvent(EVENTS_E, STATES_E)] Already contains the state [" + std::to_string(toIntegral(p_State)) +
					"] with the event [" + std::to_string(toIntegral(p_Event)) + "]");
			}
		}

		// Add guard to a timer
		void AddGuard(GUARDS_E p_Guard, TIMERS_E p_Timer)
		{
			const auto& timer = m_Timers.find(p_Timer);
			if (timer == m_Timers.end())
			{
				LogIssue("[fsm::AddGuard(GUARDS_E, TIMERS_E)] Unknown timer [" + std::to_string(toIntegral(p_Timer)) + "]");
				return;
			}

			const auto& guard = m_Guards.find(p_Guard);
			if (guard == m_Guards.end())
			{
				LogIssue("[fsm::AddGuard(GUARDS_E, TIMERS_E)] Unknown guard [" + std::to_string(toIntegral(p_Guard)) + "]");
				return;
			}

			const auto& timerGuard = std::find_if(timer->second.Guards.begin(), timer->second.Guards.end(), [p_Guard](fsm_guard_data* guard) { return guard->Id == p_Guard; });
			if (timerGuard == timer->second.Guards.end()) {
				timer->second.Guards.push_back(&guard->second);
			}
			else {
				LogIssue("[fsm::AddGuard(GUARDS_E, TIMERS_E)] The timer [" + std::to_string(toIntegral(p_Timer)) +
					"] already contains the guard [" + std::to_string(toIntegral(p_Guard)) + "]");
			}
		}

		// Add guard to a transition
		void AddGuard(GUARDS_E p_Guard, TRANSITIONS_E p_Transition)
		{
			const auto& transition = m_Transitions.find(p_Transition);
			if (transition == m_Transitions.end())
			{
				LogIssue("[fsm::AddGuard(GUARDS_E, TRANSITIONS_E)] Unknown transition [" + std::to_string(toIntegral(p_Transition)) + "]");
			}
			else
			{
				const auto& guard = m_Guards.find(p_Guard);
				if (guard == m_Guards.end())
				{
					LogIssue("[fsm::AddGuard(GUARDS_E, TRANSITIONS_E)] Unknown guard [" + std::to_string(toIntegral(p_Guard)) + "]");
				}
				else
				{
					const auto& transitionGuard = std::find_if(transition->second.Guards.begin(), transition->second.Guards.end(), [p_Guard](fsm_guard_data* guard) { return guard->Id == p_Guard; });
					if (transitionGuard == transition->second.Guards.end()) {
						transition->second.Guards.push_back(&guard->second);
					}
					else {
						LogIssue("[fsm::AddGuard(GUARDS_E, TRANSITIONS_E)] The transition [" + std::to_string(toIntegral(p_Transition)) +
							"] already contains the guard [" + std::to_string(toIntegral(p_Guard)) + "]");
					}
				}
			}
		}

		// Add guard to an event in a state
		void AddGuard(GUARDS_E p_Guard, EVENTS_E p_Event, STATES_E p_State) {
			const auto& state = m_States.find(p_State);
			if (state == m_States.end())
			{
				LogIssue("[fsm::AddGuard(GUARDS_E, EVENTS_E, STATES_E)] Unknown state [" + std::to_string(toIntegral(p_State)) + "]");
			}
			else
			{
				const auto& event = m_Events.find(p_Event);
				if (event == m_Events.end())
				{
					LogIssue("[fsm::AddGuard(GUARDS_E, EVENTS_E, STATES_E)] Unknown event [" + std::to_string(toIntegral(p_Event)) + "]");
				}
				else
				{
					const auto& guard = m_Guards.find(p_Guard);
					if (guard == m_Guards.end())
					{
						LogIssue("[fsm::AddGuard(GUARDS_E, EVENTS_E, STATES_E)] Unknown guard [" + std::to_string(toIntegral(p_Guard)) + "]");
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
								LogIssue("[fsm::AddGuard(GUARDS_E, EVENTS_E, STATES_E)] Already contains the state [" + std::to_string(toIntegral(p_State)) +
									"] with the event [" + std::to_string(toIntegral(p_Event)) + "] executing the guard [" + std::to_string(toIntegral(p_Guard)) + "]");
							}
						}
					}
				}
			}
		}

		// Add timer to a state
		void AddTimer(TIMERS_E p_Timer, STATES_E p_State)
		{
			const auto& state = m_States.find(p_State);
			if (state == m_States.end())
			{
				LogIssue("[fsm::AddTimer(TIMERS_E, STATES_E)] Unknown state [" + std::to_string(toIntegral(p_State)) + "]");
			}
			else
			{
				const auto& timer = m_Timers.find(p_Timer);
				if (timer == m_Timers.end())
				{
					LogIssue("[fsm::AddTimer(TIMERS_E, STATES_E)] Unknown timer [" + std::to_string(toIntegral(p_Timer)) + "]");
				}
				else
				{
					const auto& stateTimer = std::find_if(state->second.Timers.begin(), state->second.Timers.end(), [p_Timer](fsm_timer_data* timer) { return timer->Id == p_Timer; });
					if (stateTimer == state->second.Timers.end()) {
						state->second.Timers.push_back(&timer->second);
					}
					else {
						LogIssue("[fsm::AddTimer(TIMERS_E, STATES_E)] Already contains the timer [" + std::to_string(toIntegral(p_Timer)) + "]");
					}
				}
			}
		}

		// Add transition to a state
		void AddTransition(TRANSITIONS_E p_Transition, STATES_E p_State)
		{
			const auto& state = m_States.find(p_State);
			if (state == m_States.end())
			{
				LogIssue("[fsm::AddTransition(TRANSITIONS_E, STATES_E)] Unknown state [" + std::to_string(toIntegral(p_State)) + "]");
			}
			else
			{
				const auto& transition = m_Transitions.find(p_Transition);
				if (transition == m_Transitions.end())
				{
					LogIssue("[fsm::AddTransition(TRANSITIONS_E, STATES_E)] Unknown transition [" + std::to_string(toIntegral(p_Transition)) + "]");
				}
				else
				{
					const auto& stateTransition = std::find_if(state->second.Transitions.begin(), state->second.Transitions.end(), [p_Transition](fsm_transition_data* transition) { return transition->Id == p_Transition; });
					if (stateTransition == state->second.Transitions.end()) {
						state->second.Transitions.push_back(&transition->second);
					}
					else {
						LogIssue("[fsm::AddTransition(TRANSITIONS_E, STATES_E)] Already contains the transition [" + std::to_string(toIntegral(p_Transition)) + "]");
					}
				}
			}
		}

		// Add transition to a timer
		void AddTransition(TRANSITIONS_E p_Transition, TIMERS_E p_Timer) {
			const auto& timer = m_Timers.find(p_Timer);
			if (timer == m_Timers.end())
			{
				LogIssue("[fsm::AddTransition(TRANSITIONS_E, TIMERS_E)] Unknown timer [" + std::to_string(toIntegral(p_Timer)) + "]");
			}
			else
			{
				const auto& transition = m_Transitions.find(p_Transition);
				if (transition == m_Transitions.end())
				{
					LogIssue("[fsm::AddTransition(TRANSITIONS_E, TIMERS_E)] Unknown transition [" + std::to_string(toIntegral(p_Transition)) + "]");
				}
				else
				{
					const auto& timerTransition = std::find_if(timer->second.Transitions.begin(), timer->second.Transitions.end(), [p_Transition](fsm_transition_data* transition) { return transition->Id == p_Transition; });
					if (timerTransition == timer->second.Transitions.end()) {
						timer->second.Transitions.push_back(&transition->second);
					}
					else {
						LogIssue("[fsm::AddTransition(TRANSITIONS_E, TIMERS_E)] The timer [" + std::to_string(toIntegral(p_Timer)) +
							"] already executes the transition [" + std::to_string(toIntegral(p_Transition)) + "]");
					}
				}
			}
		}

		// Add transition to an event in a state
		void AddTransition(TRANSITIONS_E p_Transition, EVENTS_E p_Event, STATES_E p_State)
		{
			const auto& state = m_States.find(p_State);
			if (state == m_States.end())
			{
				LogIssue("[fsm::AddTransition(TRANSITIONS_E, EVENTS_E, STATES_E)] Unknown state [" + std::to_string(toIntegral(p_State)) + "]");
			}
			else
			{
				const auto& event = m_Events.find(p_Event);
				if (event == m_Events.end())
				{
					LogIssue("[fsm::AddTransition(TRANSITIONS_E, EVENTS_E, STATES_E)] Unknown event [" + std::to_string(toIntegral(p_Event)) + "]");
				}
				else
				{
					const auto& transition = m_Transitions.find(p_Transition);
					if (transition == m_Transitions.end())
					{
						LogIssue("[fsm::AddTransition(TRANSITIONS_E, EVENTS_E, STATES_E)] Unknown transition [" + std::to_string(toIntegral(p_Transition)) + "]");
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
								LogIssue("[fsm::AddTransition(TRANSITIONS_E, EVENTS_E, STATES_E)] Already contains the state [" + std::to_string(toIntegral(p_State)) +
									"] with the event [" + std::to_string(toIntegral(p_Event)) + "] executing the transition [" + std::to_string(toIntegral(p_Transition)) + "]");
							}
						}
					}

				}

			}
		}

		void AddEntryAction(ACTIONS_E p_Action, STATES_E p_State)
		{
			const auto& state = m_States.find(p_State);
			if (state == m_States.end())
			{
				LogIssue("[fsm::AddEntryAction(ACTIONS_E, STATES_E)] Unknown state [" + std::to_string(toIntegral(p_State)) + "]");
			}
			else
			{
				const auto& action = m_Actions.find(p_Action);
				if (action == m_Actions.end())
				{
					LogIssue("[fsm::AddEntryAction(ACTIONS_E, STATES_E)] Unknown action [" + std::to_string(toIntegral(p_Action)) + "]");
				}
				else
				{
					const auto& stateEntryAction = std::find_if(state->second.EntryActions.begin(), state->second.EntryActions.end(), [p_Action](fsm_action_data* action) { return action->Id == p_Action; });
					if (stateEntryAction == state->second.EntryActions.end()) {
						state->second.EntryActions.push_back(&action->second);
					}
					else {
						LogIssue("[fsm::AddEntryAction(ACTIONS_E, STATES_E)] Already contains the state [" + std::to_string(toIntegral(p_State)) +
							"] with the entry action [" + std::to_string(toIntegral(p_Action)) + "]");
					}
				}
			}
		}

		void AddPeriodicAction(ACTIONS_E p_Action, STATES_E p_State)
		{
			const auto& state = m_States.find(p_State);
			if (state == m_States.end())
			{
				LogIssue("[fsm::AddPeriodicAction(ACTIONS_E, STATES_E)] Unknown state [" + std::to_string(toIntegral(p_State)) + "]");
			}
			else
			{
				const auto& action = m_Actions.find(p_Action);
				if (action == m_Actions.end())
				{
					LogIssue("[fsm::AddPeriodicAction(ACTIONS_E, STATES_E)] Unknown action [" + std::to_string(toIntegral(p_Action)) + "]");
				}
				else
				{
					const auto& statePeriodicAction = std::find_if(state->second.PeriodicActions.begin(), state->second.PeriodicActions.end(), [p_Action](fsm_action_data* action) { return action->Id == p_Action; });
					if (statePeriodicAction == state->second.PeriodicActions.end()) {
						state->second.PeriodicActions.push_back(&action->second);
					}
					else {
						LogIssue("[fsm::AddPeriodicAction(ACTIONS_E, STATES_E)] Already contains the state [" + std::to_string(toIntegral(p_State)) +
							"] with the periodic action [" + std::to_string(toIntegral(p_Action)) + "]");
					}
				}
			}
		}

		void AddExitAction(ACTIONS_E p_Action, STATES_E p_State)
		{
			const auto& state = m_States.find(p_State);
			if (state == m_States.end())
			{
				LogIssue("[fsm::AddExitAction(ACTIONS_E, STATES_E)] Unknown state [" + std::to_string(toIntegral(p_State)) + "]");
			}
			else
			{
				const auto& action = m_Actions.find(p_Action);
				if (action == m_Actions.end())
				{
					LogIssue("[fsm::AddExitAction(ACTIONS_E, STATES_E)] Unknown action [" + std::to_string(toIntegral(p_Action)) + "]");
				}
				else
				{
					const auto& stateExitAction = std::find_if(state->second.ExitActions.begin(), state->second.ExitActions.end(), [p_Action](fsm_action_data* action) { return action->Id == p_Action; });
					if (stateExitAction == state->second.ExitActions.end()) {
						state->second.ExitActions.push_back(&action->second);
					}
					else {
						LogIssue("[fsm::AddExitAction(ACTIONS_E, STATES_E)] Already contains the state [" + std::to_string(toIntegral(p_State)) +
							"] with the exit action [" + std::to_string(toIntegral(p_Action)) + "]");
					}
				}
			}
		}

		void Validate()
		{
			// Initial state must exist
			const auto initial = m_States.find(m_fsmData.InitialState);
			if (initial == m_States.end())
			{
				LogIssue("[fsm::Validate()] Unknown state [" + std::to_string(toIntegral(m_fsmData.InitialState)) + "]");
			}
			else {

				// Validate transition targets
				for (const auto& [stateId, state] : m_States)
				{
					for (const auto& transition : state.Transitions)
					{
						if (m_States.find(transition->State) == m_States.end())
						{
							LogIssue("[fsm::Validate()] Invalid transition target from state [" + std::to_string(toIntegral(stateId)) + "]");
						}
					}

					for (const auto& timer : state.Timers)
					{
						for (const auto& transition : timer->Transitions)
						{
							if (m_States.find(transition->State) == m_States.end())
							{
								LogIssue("[fsm::Validate()] Invalid timer transition target. state=" +
									std::to_string(toIntegral(stateId)) + ", timer=" + std::to_string(toIntegral(timer->Id)));
							}
						}
					}

					for (const auto& [eventId, event] : state.Events)
					{
						for (const auto& transition : event.Transitions)
						{
							if (m_States.find(transition->State) == m_States.end())
							{
								LogIssue("[fsm::Validate()] Invalid event transition target. state=" +
									std::to_string(toIntegral(stateId)) + ", event=" + std::to_string(toIntegral(eventId)));
							}
						}
					}
				}
			}
		}

		bool Initialize() {
			static_assert(std::is_default_constructible_v<INFO_S>, "INFO_S must be default-constructible when using fsm::Initialize()");

			if (BeginProcessing("[fsm::Initialize()]") == false)
			{
				return false;
			}
			const processing_scope processing{ *this };

			Validate();

			if (m_fsmData.IsFunctional == true) {
				const auto& newState = m_States.find(m_fsmData.InitialState);
				EnterState(INFO_S(), newState->second);
			}

			return m_fsmData.IsFunctional;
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

			if (m_fsmData.IsFunctional == false)
			{
				return false;
			}

			const auto& state = m_States.find(m_fsmData.CurrentState);
			if (state == m_States.end())
			{
				LogIssue("[fsm::Invoke(EventsE, INFO_S)] Unknown state [" + std::to_string(toIntegral(m_fsmData.CurrentState)) + "]");
				return false;
			}

			const auto& event = state->second.Events.find(p_Event);
			if (event == state->second.Events.end())
			{
				if (m_Events.find(p_Event) == m_Events.end())
				{
					LogIssue("[fsm::Invoke(EVENTS_E, INFO_S)] Unknown event [" + std::to_string(toIntegral(p_Event)) + "]");
				}
				return false;
			}

			if (ComputeGuardsState(p_Info, state->second.Id, event->second.Guards) == GUARD_STATE_E::OPENED)
			{
				for (const auto& action : event->second.Actions)
				{
					if (ComputeGuardsState(p_Info, state->second.Id, action->Guards) == GUARD_STATE_E::OPENED)
					{
						try {
							action->Fct(m_fsmData.Context, p_Info, state->second.Id, action->Id);
						}
						catch (const std::exception& e) {
							LogIssue("[fsm::Invoke(EVENTS_E, INFO_S)] Exception caught during action execution: " + std::string(e.what()));
						}
						catch (...) {
							LogIssue("[fsm::Invoke(EVENTS_E, INFO_S)] Unknown exception caught during action execution.");
						}
					}
				}

				fsm_transition_data* transitionToPerform = nullptr;

				if (m_fsmData.IsFunctional == true) {
					for (const auto& transition : event->second.Transitions)
					{
						if (ComputeGuardsState(p_Info, state->second.Id, transition->Guards) == GUARD_STATE_E::OPENED)
						{
							if (transitionToPerform == nullptr)
							{
								transitionToPerform = transition;
							}
							else
							{
								LogIssue("[fsm::Invoke(EVENTS_E, INFO_S)] Multiple transitions reached from the event [" + std::to_string(toIntegral(event->second.Id)) +
									"]. First transition was [" + std::to_string(toIntegral(transitionToPerform->Id)) + "], refusing transition [" + std::to_string(toIntegral(transition->Id)) + "]");

								break;
							}
						}
					}
				}

				if (m_fsmData.IsFunctional == true && transitionToPerform != nullptr)
				{
					PerformTransition(p_Info, *transitionToPerform, state->second);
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

			if (m_fsmData.IsFunctional == false)
			{
				return;
			}

			const auto& state = m_States.find(m_fsmData.CurrentState);
			if (state == m_States.end())
			{
				LogIssue("[fsm::CyclicRoutine()] Unknown state [" + std::to_string(toIntegral(m_fsmData.CurrentState)) + "]");
				return;
			}


			for (const auto& action : state->second.PeriodicActions)
			{
				if (ComputeGuardsState(p_Info, state->second.Id, action->Guards) == GUARD_STATE_E::OPENED)
				{
					try {
						action->Fct(m_fsmData.Context, p_Info, state->second.Id, action->Id);
					}
					catch (const std::exception& e) {
						LogIssue("[fsm::CyclicRoutine()] Exception caught during action execution: " + std::string(e.what()));
					}
					catch (...) {
						LogIssue("[fsm::CyclicRoutine()] Unknown exception caught during action execution.");
					}
				}
			}

			fsm_transition_data* transitionToPerform = nullptr;

			for (const auto& timer : state->second.Timers)
			{
				if (ComputeTimerState(timer) == TIMER_STATE_E::CONSUMED)
				{
					timer->InternalState = TIMER_STATE_E::ELAPSED;

					if (ComputeGuardsState(p_Info, state->second.Id, timer->Guards) == GUARD_STATE_E::OPENED)
					{
						if (transitionToPerform == nullptr)
						{
							for (const auto& action : timer->Actions)
							{
								if (ComputeGuardsState(p_Info, state->second.Id, action->Guards) == GUARD_STATE_E::OPENED)
								{
									try {
										action->Fct(m_fsmData.Context, p_Info, state->second.Id, action->Id);
									}
									catch (const std::exception& e) {
										LogIssue("[fsm::CyclicRoutine()] Exception caught during action execution: " + std::string(e.what()));
									}
									catch (...) {
										LogIssue("[fsm::CyclicRoutine()] Unknown exception caught during action execution.");
									}
								}
							}

							for (const auto& transition : timer->Transitions)
							{
								if (ComputeGuardsState(p_Info, state->second.Id, transition->Guards) == GUARD_STATE_E::OPENED)
								{
									if (transitionToPerform == nullptr)
									{
										transitionToPerform = transition;
									}
									else
									{
										LogIssue("[fsm::CyclicRoutine()] Multiple transitions reached from the timer [" + std::to_string(toIntegral(timer->Id)) +
											"]. First transition was [" + std::to_string(toIntegral(transitionToPerform->Id)) + "], refusing transition [" + std::to_string(toIntegral(transition->Id)) + "]");
									}
								}
							}
						}
						else
						{
							LogIssue("[fsm::CyclicRoutine()] Multiple transitions reached from different timers.");
						}
					}
				}
			}

			// Check for transitions from the state itself if no transition has been selected yet
			// Timers have priority over state transitions, so only check state transitions if no timer transition is selected
			if (m_fsmData.IsFunctional == true && transitionToPerform == nullptr)
			{
				for (const auto& transition : state->second.Transitions)
				{
					if (ComputeGuardsState(p_Info, state->second.Id, transition->Guards) == GUARD_STATE_E::OPENED)
					{
						if (transitionToPerform == nullptr)
						{
							transitionToPerform = transition;
						}
						else
						{
							LogIssue("[fsm::CyclicRoutine()] Multiple transitions reached from the state [" + std::to_string(toIntegral(state->second.Id)) + "]" +
								". First transition was [" + std::to_string(toIntegral(transitionToPerform->Id)) + "], refusing transition [" + std::to_string(toIntegral(transition->Id)) + "]");
						}
					}
				}
			}

			if (m_fsmData.IsFunctional == true && transitionToPerform != nullptr)
			{
				PerformTransition(p_Info, *transitionToPerform, state->second);
			}
		}

		void GenerateGraph() {
			const exclusive_scope exclusive{ *this };

			if (m_GraphOutputPath.empty() == true)
			{
				LogWarning("[fsm::GenerateGraph()] Output path is empty.");
				return;
			}

			if (!std::filesystem::exists(m_GraphOutputPath))
			{
				std::filesystem::create_directories(m_GraphOutputPath);
			}

			std::ofstream outputFilePath(m_GraphOutputPath / (m_fsmData.Name + ".dot"));
			if (outputFilePath.is_open() == true)
			{
				// Use the graph generator function to generate the graph representation of the FSM and write it to the output file
				m_GraphGeneratorFct(*this, outputFilePath);
			}
		}
	private:
		// FSM data
		struct fsm_data
		{
			std::string Name;
			STATES_E InitialState;
			STATES_E CurrentState;
			CONTEXT_S& Context;

			bool IsFunctional;

			std::vector<std::string> LogIssues;
			std::vector<std::string> LogWarnings;

			std::function<void(const std::string&)> LogsPrinter;
		};

		// ===============================================================================================================================

		// FSM guard, action, transition, timer, event and state data
		struct fsm_guard_data
		{
			GUARDS_E Id;
			GUARD_STATE_E InternalState;

			GuardFct Fct;

			std::string Name;
		};

		struct fsm_action_data
		{
			ACTIONS_E Id;
			std::string Name;
			ActionFct Fct;

			std::list<fsm_guard_data*> Guards;
		};

		struct fsm_transition_data
		{
			TRANSITIONS_E Id;
			std::string Name;
			STATES_E State;

			std::list<fsm_guard_data*> Guards;
			std::list<fsm_action_data*> Actions;
			std::set<ACTIONS_E> UActions;
		};

		struct fsm_timer_data
		{
			TIMERS_E Id;
			std::string Name;
			std::chrono::nanoseconds Duration;
			std::chrono::nanoseconds StartAt;
			std::chrono::nanoseconds StopAt;
			TIMER_STATE_E InternalState;

			std::list<fsm_guard_data*> Guards;
			std::list<fsm_action_data*> Actions;
			std::list<fsm_transition_data*> Transitions;
		};

		struct fsm_event_data
		{
			EVENTS_E Id;
			std::string Name;

			std::list<fsm_guard_data*> Guards;
			std::list<fsm_action_data*> Actions;
			std::list<fsm_transition_data*> Transitions;
		};

		struct fsm_state_data
		{
			STATES_E Id;
			std::string Name;

			std::map<EVENTS_E, fsm_event_data> Events;
			std::list<fsm_timer_data*> Timers;

			std::list<fsm_action_data*> EntryActions;
			std::list<fsm_action_data*> PeriodicActions;
			std::list<fsm_action_data*> ExitActions;

			std::list<fsm_transition_data*> Transitions;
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

		GUARD_STATE_E ComputeGuardsState(const INFO_S& p_Info, const STATES_E p_State, std::list<fsm_guard_data*>& p_Guards)
		{
			GUARD_STATE_E guardState = GUARD_STATE_E::OPENED;
			for (const auto& guard : p_Guards)
			{
				try {
					guard->InternalState = guard->Fct(m_fsmData.Context, p_Info, p_State, guard->Id);
				}
				catch (const std::exception& e) {
					guard->InternalState = GUARD_STATE_E::CLOSED;
					LogIssue("[fsm::ComputeGuardsState(INFO_S, STATES_E, fsm_state_data)] Exception caught during action execution: " + std::string(e.what()));
				}
				catch (...) {
					guard->InternalState = GUARD_STATE_E::CLOSED;
					LogIssue("[fsm::ComputeGuardsState(INFO_S, STATES_E, fsm_state_data)] Unknown exception caught during action execution.");
				}

				if (guard->InternalState == GUARD_STATE_E::CLOSED)
				{
					guardState = GUARD_STATE_E::CLOSED;
					break;
				}
			}
			return guardState;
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

		static TIMER_STATE_E ComputeTimerState(fsm_timer_data* timer)
		{
			if ((timer->InternalState == TIMER_STATE_E::RUNNING) && (timer->StartAt + timer->Duration <= std::chrono::steady_clock::now().time_since_epoch()))
			{
				return TIMER_STATE_E::CONSUMED;
			}
			return timer->InternalState;
		}

		void EnterState(const INFO_S& p_Info, const fsm_state_data& p_CurrentState)
		{
			if (m_fsmData.IsFunctional == false) {
				return;
			}

			for (const auto& timer : p_CurrentState.Timers)
			{
				StartTimer(timer);
			}

			for (const auto& action : p_CurrentState.EntryActions)
			{
				if (ComputeGuardsState(p_Info, p_CurrentState.Id, action->Guards) == GUARD_STATE_E::OPENED)
				{
					try {
						action->Fct(m_fsmData.Context, p_Info, p_CurrentState.Id, action->Id);
					}
					catch (const std::exception& e) {
						LogIssue("[fsm::EnterState(INFO_S, fsm_state_data)] Exception caught during action execution: " + std::string(e.what()));
					}
					catch (...) {
						LogIssue("[fsm::EnterState(INFO_S, fsm_state_data)] Unknown exception caught during action execution.");
					}
				}
			}

			m_fsmData.CurrentState = p_CurrentState.Id;
		}

		void PerformTransition(const INFO_S& p_Info, const fsm_transition_data& p_Transition, fsm_state_data& p_CurrentState)
		{
			if (m_fsmData.IsFunctional == false) {
				return;
			}

			const auto& newState = m_States.find(p_Transition.State);
			if (newState == m_States.end())
			{
				LogIssue("[fsm::PerformTransition(INFO_S, fsm_transition_data, fsm_state_data)] Couldn't find the state " + std::to_string(toIntegral(p_Transition.State)));
			}
			else
			{
				for (const auto& action : p_CurrentState.ExitActions)
				{
					if (ComputeGuardsState(p_Info, p_CurrentState.Id, action->Guards) == GUARD_STATE_E::OPENED)
					{
						try {
							action->Fct(m_fsmData.Context, p_Info, p_CurrentState.Id, action->Id);
						}
						catch (const std::exception& e) {
							LogIssue("[fsm::PerformTransition(INFO_S, fsm_transition_data, fsm_state_data)] Exception caught during action execution: " + std::string(e.what()));
						}
						catch (...) {
							LogIssue("[fsm::PerformTransition(INFO_S, fsm_transition_data, fsm_state_data)] Unknown exception caught during action execution.");
						}
					}
				}

				if (m_fsmData.IsFunctional == false) {
					return;
				}

				for (const auto& action : p_Transition.Actions)
				{
					if (ComputeGuardsState(p_Info, p_CurrentState.Id, action->Guards) == GUARD_STATE_E::OPENED)
					{
						try {
							action->Fct(m_fsmData.Context, p_Info, p_CurrentState.Id, action->Id);
						}
						catch (const std::exception& e) {
							LogIssue("[fsm::PerformTransition(INFO_S, fsm_transition_data, fsm_state_data)] Exception caught during action execution: " + std::string(e.what()));
						}
						catch (...) {
							LogIssue("[fsm::PerformTransition(INFO_S, fsm_transition_data, fsm_state_data)] Unknown exception caught during action execution.");
						}
					}
				}

				if (m_fsmData.IsFunctional == false) {
					return;
				}

				EnterState(p_Info, newState->second);
			}
		}

		void StartTimer(fsm_timer_data* timer)
		{
			timer->StartAt = std::chrono::steady_clock::now().time_since_epoch();
			timer->InternalState = TIMER_STATE_E::RUNNING;
		}

		void StopTimer(fsm_timer_data* timer)
		{
			if (timer->InternalState == TIMER_STATE_E::RUNNING)
			{
				timer->StopAt = std::chrono::steady_clock::now().time_since_epoch();
				timer->InternalState = TIMER_STATE_E::STOPPED;
			}
		}

		void ContinueTimer(fsm_timer_data* timer)
		{
			if (timer->InternalState == TIMER_STATE_E::STOPPED)
			{
				timer->StartAt = std::chrono::steady_clock::now().time_since_epoch() - (timer->StopAt - timer->StartAt);
				timer->InternalState = TIMER_STATE_E::RUNNING;
			}
		}

		void ResetTimer(fsm_timer_data* timer)
		{
			timer->StartAt = std::chrono::nanoseconds::zero();
			timer->StopAt = std::chrono::nanoseconds::zero();
			timer->InternalState = TIMER_STATE_E::CREATED;
		}

		// Releases the fsm when Initialize, Invoke or CyclicRoutine returns.
		struct processing_scope
		{
			fsm& Fsm;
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
			explicit exclusive_scope(fsm& p_Fsm)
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
			fsm& Fsm;
			const bool IsLocking;
		};

		// Actions must not call Initialize, Invoke or CyclicRoutine: what an action finds out is acted upon by the guards of
		// the transitions that follow it. Only the thread running the actions can find its own id in m_ProcessingThread, and
		// it already holds the lock, so it can record the issue; locking again would deadlock.
		bool BeginProcessing(const char* p_Caller)
		{
			if (m_ProcessingThread.load(std::memory_order_relaxed) == std::this_thread::get_id())
			{
				LogIssue(std::string(p_Caller) + " Called from an action: actions must not drive the fsm, use guarded transitions instead");
				return false;
			}
			m_Lock.lock();
			m_ProcessingThread.store(std::this_thread::get_id(), std::memory_order_relaxed);
			return true;
		}

		void LogIssue(const std::string& p_Message)
		{
			m_fsmData.LogIssues.push_back(p_Message);
			m_fsmData.IsFunctional = false;
		}

		void LogWarning(const std::string& p_Message)
		{
			m_fsmData.LogWarnings.push_back(p_Message);
		}

		// ================================================================================================================================

		fsm_data m_fsmData;

		LOCK_T m_Lock;
		// The thread running Initialize, Invoke or CyclicRoutine; none otherwise.
		std::atomic<std::thread::id> m_ProcessingThread;

		std::filesystem::path m_GraphOutputPath;
		FsmGraphFct<CONTEXT_S, INFO_S, STATES_E, EVENTS_E, TIMERS_E, TRANSITIONS_E, GUARDS_E, ACTIONS_E, LOCK_T>* m_GraphGeneratorFct;

		std::map<ACTIONS_E, fsm_action_data> m_Actions;
		std::map<GUARDS_E, fsm_guard_data> m_Guards;
		std::map<TRANSITIONS_E, fsm_transition_data> m_Transitions;
		std::map<EVENTS_E, fsm_event_data> m_Events;
		std::map<TIMERS_E, fsm_timer_data> m_Timers;
		std::map<STATES_E, fsm_state_data> m_States;
	};
}