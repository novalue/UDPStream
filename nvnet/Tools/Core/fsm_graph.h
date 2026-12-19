#pragma once

#include <functional>
#include <fstream>
#include <string_view>

#include "../type_string.h"

namespace core {
	// The default lock of an fsm: for an fsm used by a single thread, which then pays nothing for locking.
	struct fsm_no_lock
	{
		void lock() noexcept {}
		void unlock() noexcept {}
	};

	template<typename CONTEXT_S, typename INFO_S, typename STATES_E, typename EVENTS_E, typename TIMERS_E, typename TRANSITIONS_E, typename GUARDS_E, typename ACTIONS_E>
	class fsm_definition;

	template<typename CONTEXT_S, typename INFO_S, typename STATES_E, typename EVENTS_E, typename TIMERS_E, typename TRANSITIONS_E, typename GUARDS_E, typename ACTIONS_E, typename LOCK_T = fsm_no_lock>
	class fsm_instance;

	template<typename CONTEXT_S, typename INFO_S, typename STATES_E, typename EVENTS_E, typename TIMERS_E, typename TRANSITIONS_E, typename GUARDS_E, typename ACTIONS_E, typename LOCK_T = fsm_no_lock>
	class fsm;

	// Draws one instance: the definition, with the current state, the last guard results and the timer states of the instance.
	template<typename CONTEXT_S, typename INFO_S, typename STATES_E, typename EVENTS_E, typename TIMERS_E, typename TRANSITIONS_E, typename GUARDS_E, typename ACTIONS_E, typename LOCK_T>
	using FsmGraphFct = void(const fsm_instance<CONTEXT_S, INFO_S, STATES_E, EVENTS_E, TIMERS_E, TRANSITIONS_E, GUARDS_E, ACTIONS_E, LOCK_T>& p_Fsm, std::ofstream& p_OutputFile);

	template<typename CONTEXT_S, typename INFO_S, typename STATES_E, typename EVENTS_E, typename TIMERS_E, typename TRANSITIONS_E, typename GUARDS_E, typename ACTIONS_E, typename LOCK_T>
	void DefaultFsmGraphGenerator (const fsm_instance<CONTEXT_S, INFO_S, STATES_E, EVENTS_E, TIMERS_E, TRANSITIONS_E, GUARDS_E, ACTIONS_E, LOCK_T>& p_Fsm, std::ofstream& p_OutputFile) {
		auto Escape = [](std::string_view p_Text) -> std::string
		{
			std::string result;
			result.reserve(p_Text.size());

			for (const char character : p_Text)
			{
				switch (character)
				{
					case '\\':
						result += "\\\\";
						break;

					case '"':
						result += "\\\"";
						break;

					case '\n':
						result += "\\n";
						break;

					case '\r':
						break;

					case '{':
					case '}':
					case '<':
					case '>':
					case '|':
						result += '\\';
						result += character;
						break;

					default:
						result += character;
						break;
				}
			}

			return result;
		};

		auto DurationToMicroseconds = [](const std::chrono::nanoseconds& p_Duration) -> double
		{
			return static_cast<double>(p_Duration.count()) / 1000.0;
		};

		auto JoinGuards = [&](const auto& p_Guards) -> std::string
		{
			std::ostringstream result;
			result << "<TABLE BORDER=\"0\" CELLBORDER=\"1\" CELLSPACING=\"0\" CELLPADDING=\"4\" BGCOLOR=\"coral\">";
			result << "<TR><TD ALIGN=\"LEFT\"><B>Guards: </B></TD></TR>";

			for (const auto* guard : p_Guards)
			{
				if (p_Fsm.GuardStateToString(p_Fsm.GuardState(*guard)) == "OPENED")
				{
					result << "<TR><TD ALIGN=\"LEFT\" BGCOLOR=\"lightgreen\"><B>" << Escape(guard->Name) << "</B></TD></TR>";
				}
				else
				{
					result << "<TR><TD ALIGN=\"LEFT\" BGCOLOR=\"lightcoral\"><B>" << Escape(guard->Name) << "</B></TD></TR>";
				}
			}

			result << "</TABLE>";

			return result.str();
		};

		auto JoinActions = [&](const auto& p_Actions, const bool p_DefaultTitle = true) -> std::string
		{
			std::ostringstream result;
			result << "<TABLE BORDER=\"0\" CELLBORDER=\"0\" CELLSPACING=\"0\" CELLPADDING=\"3\" BGCOLOR=\"indigo\">";
			if (p_DefaultTitle)
			{
				result << "<TR><TD ALIGN=\"LEFT\"><FONT COLOR=\"white\"><B>Actions:</B></FONT></TD></TR>";
			}

			for (const auto* action : p_Actions)
			{
				result << "<TR><TD>";
				result << "<TABLE BORDER=\"0\" CELLBORDER=\"1\" CELLSPACING=\"0\" CELLPADDING=\"4\" BGCOLOR=\"antiquewhite\">";
				result << "<TR><TD ALIGN=\"LEFT\"><B>" << Escape(action->Name) << "</B></TD></TR>";

				if (!action->Guards.empty())
				{
					result << "<TR><TD>" << JoinGuards(action->Guards) << "</TD></TR>";
				}

				result << "</TABLE>";
				result << "</TD></TR>";
			}

			result << "</TABLE>";

			return result.str();
		};

		auto TransitionLabel = [&](const auto* p_Transition) -> std::string
		{
			std::ostringstream result;
			result << "<TABLE BORDER=\"1\" STYLE=\"ROUNDED\" CELLBORDER=\"0\" CELLSPACING=\"0\" CELLPADDING=\"4\" BGCOLOR=\"lightblue\">";
			result << "<TR><TD><FONT COLOR=\"midnightblue\"><B>" << Escape(p_Transition->Name) << "</B></FONT></TD></TR>";

			if (!p_Transition->Guards.empty())
			{
				result << "<TR><TD>" << JoinGuards(p_Transition->Guards) << "</TD></TR>";
			}

			if (!p_Transition->Actions.empty())
			{
				result << "<TR><TD>" << JoinActions(p_Transition->Actions) << "</TD></TR>";
			}

			result << "</TABLE>";

			return result.str();
		};

		auto JoinTransitions = [&](const auto& p_Transitions) -> std::string
		{
			std::ostringstream result;
			result << "<TABLE BORDER=\"0\" CELLBORDER=\"1\" CELLSPACING=\"0\" CELLPADDING=\"2\" BGCOLOR=\"lightblue\">";
			result << "<TR><TD ALIGN=\"LEFT\"><B>Transitions:</B></TD></TR>";

			for (const auto* transition : p_Transitions)
			{
				result << "<TR><TD>";
				result << "<TABLE BORDER=\"0\" CELLBORDER=\"0\" CELLSPACING=\"0\" CELLPADDING=\"4\" BGCOLOR=\"lightblue\">";
				result << "<TR><TD><FONT COLOR=\"midnightblue\"><B>" << Escape(transition->Name) << "</B></FONT></TD></TR>";

				if (!transition->Guards.empty())
				{
					result << "<TR><TD>" << JoinGuards(transition->Guards) << "</TD></TR>";
				}

				if (!transition->Actions.empty())
				{
					result << "<TR><TD>" << JoinActions(transition->Actions) << "</TD></TR>";
				}

				result << "</TABLE>";
				result << "</TD></TR>";
			}

			result << "</TABLE>";

			return result.str();
		};

		auto JoinEvents = [&](const auto& p_Events, const bool p_DefaultTitle = true) -> std::string
		{
			std::ostringstream result;
			result << "<TABLE BORDER=\"0\" CELLBORDER=\"0\" CELLSPACING=\"0\" CELLPADDING=\"3\" BGCOLOR=\"slateblue\">";
			if (p_DefaultTitle)
			{
				result << "<TR><TD ALIGN=\"LEFT\"><FONT COLOR=\"white\"><B>Events:</B></FONT></TD></TR>";
			}

			for (const auto& eventPair : p_Events)
			{
				const auto& event = eventPair.second;

				result << "<TR><TD>";
				result << "<TABLE BORDER=\"0\" CELLBORDER=\"0\" CELLSPACING=\"0\" CELLPADDING=\"4\" BGCOLOR=\"lightblue\">";
				result << "<TR><TD ALIGN=\"LEFT\"><FONT COLOR=\"red\"><B>" << Escape(event.Name) << "</B></FONT></TD></TR>";

				if (!event.Guards.empty())
				{
					result << "<TR><TD>" << JoinGuards(event.Guards) << "</TD></TR>";
				}

				if (!event.Actions.empty())
				{
					result << "<TR><TD>" << JoinActions(event.Actions) << "</TD></TR>";
				}

				if (!event.Transitions.empty())
				{
					result << "<TR><TD>" << JoinTransitions(event.Transitions) << "</TD></TR>";
				}

				result << "</TABLE></TD></TR>";
			}

			result << "</TABLE>";

			return result.str();
		};

		

		const auto& definition = p_Fsm.m_Definition;
		const auto& m_States = definition.m_States;
		const nv::string graphName = nv::string::Format<"%^ #%^">(definition.m_Name, p_Fsm.m_InstanceId);

		p_OutputFile << "digraph FSM {\n";
		p_OutputFile << "    graph [rankdir=LR, compound=true, fontname=\"Consolas\", bgcolor=\"white\", nodesep=0.7, ranksep=1.0, dpi = 300];\n";
		p_OutputFile << "    node [shape=plain, fontname=\"Consolas\"];\n";
		p_OutputFile << "    edge [fontname=\"Consolas\", fontsize=10];\n\n";
		p_OutputFile << "    label=<\n<TABLE BORDER=\"1\" STYLE=\"ROUNDED\" COLOR=\"#A64D79\" BGCOLOR=\"#F5E6F2\" CELLBORDER=\"0\" CELLSPACING=\"0\" CELLPADDING=\"4\">\n"
			"<TR><TD><FONT COLOR=\"purple\" POINT-SIZE=\"32\"><B>" << Escape(graphName) << "</B></FONT></TD></TR></TABLE>\n>;\n";
		p_OutputFile << "    labelloc=\"t\";\n";
		p_OutputFile << "    fontsize=22;\n\n";

		// State nodes.
		for (const auto& statePair : m_States)
		{
			const auto& state = statePair.second;

			p_OutputFile << "    state_" << p_Fsm.toIntegral(state.Id) << " [label=<\n";
			p_OutputFile << "<TABLE BORDER=\"1\" CELLBORDER=\"1\" CELLSPACING=\"0\" CELLPADDING=\"4\" BGCOLOR=\"#EAF2F8\">\n";
			p_OutputFile << "<TR>"
				<< ((state.Id == p_Fsm.m_CurrentState) ? "<TD ALIGN=\"CENTER\" VALIGN=\"MIDDLE\" BGCOLOR=\"#2E86C1\"><FONT FACE=\"Segoe UI Symbol\" POINT-SIZE=\"14\"><B>&#8618;</B></FONT></TD>" :
					"<TD ALIGN=\"CENTER\" VALIGN=\"MIDDLE\" BGCOLOR=\"#2E86C1\"></TD>")
				<< "<TD ALIGN=\"LEFT\" VALIGN=\"MIDDLE\" BGCOLOR=\"#2E86C1\"><FONT COLOR=\"white\"><B>"
				<< Escape(state.Name) << ((state.Id == definition.m_InitialState) ? " (Initial)" : "")
				<< "</B></FONT></TD></TR>";


			if (!state.EntryActions.empty())
			{
				p_OutputFile << "<TR><TD ALIGN=\"LEFT\" COLSPAN=\"2\"><B>Entry actions:</B></TD></TR>";
				p_OutputFile << "<TR><TD COLSPAN=\"2\">" << JoinActions(state.EntryActions, false) << "</TD></TR>";
			}

			if (!state.PeriodicActions.empty())
			{
				p_OutputFile << "<TR><TD ALIGN=\"LEFT\" COLSPAN=\"2\"><B>Periodic actions:</B></TD></TR>";
				p_OutputFile << "<TR><TD COLSPAN=\"2\">" << JoinActions(state.PeriodicActions, false) << "</TD></TR>";
			}

			if (!state.ExitActions.empty())
			{
				p_OutputFile << "<TR><TD ALIGN=\"LEFT\" COLSPAN=\"2\"><B>Exit actions:</B></TD></TR>";
				p_OutputFile << "<TR><TD COLSPAN=\"2\">" << JoinActions(state.ExitActions, false) << "</TD></TR>";
			}

			if (!state.Events.empty())
			{
				p_OutputFile << "<TR><TD ALIGN=\"LEFT\" COLSPAN=\"2\"><B>Events: </B></TD></TR>";
				p_OutputFile << "<TR><TD COLSPAN=\"2\">" << JoinEvents(state.Events, false) << "</TD></TR>";
			}

			if (!state.Timers.empty())
			{
				p_OutputFile << "<TR><TD ALIGN=\"LEFT\" COLSPAN=\"2\"><B>Timers:</B></TD></TR>";
				
				for (const auto* timer : state.Timers)
				{
					p_OutputFile << "<TR><TD ALIGN=\"LEFT\" COLSPAN=\"2\">";
					p_OutputFile << "<TABLE BORDER=\"1\" CELLBORDER=\"0\" CELLSPACING=\"0\" CELLPADDING=\"4\" BGCOLOR=\"lightblue\">";
					p_OutputFile << "<TR><TD ALIGN=\"LEFT\">" << Escape(timer->Name) << ":</TD><TD ALIGN=\"RIGHT\">"<< DurationToMicroseconds(timer->Duration) << " µs</TD></TR>";

					if (!timer->Guards.empty())
					{
						p_OutputFile << "<TR><TD COLSPAN=\"2\">" << JoinGuards(timer->Guards) << "</TD></TR>";
					}

					if (!timer->Actions.empty())
					{
						p_OutputFile << "<TR><TD COLSPAN=\"2\">" << JoinActions(timer->Actions) << "</TD></TR>";
					}

					if (!timer->Transitions.empty())
					{
						p_OutputFile << "<TR><TD COLSPAN=\"2\">" << JoinTransitions(timer->Transitions) << "</TD></TR>";
					}

					p_OutputFile << "</TABLE></TD></TR>";
				}

			}

			p_OutputFile << "</TABLE>";
			p_OutputFile << "\n>];\n\n";
		}

		// Event and timer trigger nodes.
		for (const auto& statePair : m_States)
		{
			const auto& sourceState = statePair.second;

			for (const auto* transition : sourceState.Transitions)
			{
				p_OutputFile << "    state_" << p_Fsm.toIntegral(sourceState.Id)
					<< " -> state_" << p_Fsm.toIntegral(transition->State)
					<< " [label=<\n" << TransitionLabel(transition)
					<< "\n>, color=\"#1B4F72\", penwidth=1.5];\n";
			}

			// Events belonging to this state.
			for (const auto& eventPair : sourceState.Events)
			{
				const auto& event = eventPair.second;
				if (event.Transitions.empty())
				{
					continue;
				}

				const nv::string eventIdText = nv::string::Format<"event_%^_%^">(p_Fsm.toIntegral(sourceState.Id), p_Fsm.toIntegral(event.Id));
				const std::string_view eventId = eventIdText.View();

				p_OutputFile << "    " << eventId
					<< " [shape=box, style=\"rounded,filled\", "
					"fillcolor=\"#FCF3CF\", color=\"#B7950B\", "
					"label=\"" << Escape(event.Name) << "\"];\n";

				p_OutputFile << "    state_" << p_Fsm.toIntegral(sourceState.Id)
					<< " -> " << eventId
					<< " [style=dashed, color=\"#B7950B\", label=\"EVENT\"];\n";

				for (const auto* transition : event.Transitions)
				{
					p_OutputFile << "    " << eventId
						<< " -> state_" << p_Fsm.toIntegral(transition->State)
						<< " [color=\"#B7950B\", penwidth=1.5, label=<\n" 
						<< TransitionLabel(transition)
						<< "\n>];\n";
				}
			}

			// Timers attached to this state.
			for (const auto* timer : sourceState.Timers)
			{
				if (timer->Transitions.empty())
				{
					continue;
				}

				const nv::string timerIdText = nv::string::Format<"timer_%^_%^">(p_Fsm.toIntegral(sourceState.Id), p_Fsm.toIntegral(timer->Id));
				const std::string_view timerId = timerIdText.View();

				std::ostringstream timerLabel;
				timerLabel << "<TABLE BORDER=\"0\" CELLSPACING=\"0\" CELLPADDING=\"4\">"; 
				timerLabel <<"<TR><TD ALIGN = \"LEFT\">" << timer->Name << ":</TD><TD ALIGN=\"RIGHT\">"<< DurationToMicroseconds(timer->Duration) << " µs</TD></TR></TABLE>";

				p_OutputFile << "    " << timerId
					<< " [shape=box, style=\"rounded,filled\", "
					"fillcolor=\"#D6EAF8\", color=\"#2874A6\", "
					"label=<\n" << timerLabel.str() << "\n>];\n";

				p_OutputFile << "    state_" << p_Fsm.toIntegral(sourceState.Id)
					<< " -> " << timerId
					<< " [style=dashed, color=\"#2874A6\", label=\"" << p_Fsm.TimerStateToString(p_Fsm.TimerState(*timer)) << "\"];\n";

				for (const auto* transition : timer->Transitions)
				{
					p_OutputFile << "    " << timerId
						<< " -> state_" << p_Fsm.toIntegral(transition->State)
						<< " [color=\"#2874A6\", penwidth=1.5, label=<\n"
						<< TransitionLabel(transition)
						<< "\n>];\n";
				}
			}
		}

		p_OutputFile << "}\n";
	};
}