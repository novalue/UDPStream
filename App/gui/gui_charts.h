#pragma once
// The statistics as pictures: values over time as lines, and how delays are distributed.

#include <cstdint>
#include <span>
#include <string>
#include <string_view>
#include <vector>
#include "app_stats.h"
#include "gui_ui.h"

namespace gui {

enum class value_kind : uint8_t { NUMBER, RATE, BYTES };

struct series {
	std::string_view Name;
	color Color = 0;
	// One a time; NaN leaves a gap.
	const std::vector<float>* Values = nullptr;
};

struct graph_options {
	// After the numbers of a NUMBER.
	std::string_view Unit;
	value_kind Kind = value_kind::NUMBER;
	float WindowSeconds = 60;
	bool IsZeroBased = true;
	int32_t Decimals = 1;
};

std::string FormatValue(double value, const graph_options& options);
// "850 µs", "12.3 ms", "1.20 s"
std::string FormatDelay(double microseconds);

// Times in seconds, ascending, the newest 0 and the older negative. A legend entry clicked hides its line.
void LineGraph(ui& context, const rect& area, std::string_view name, std::string_view title, const std::vector<float>& times,
	std::span<const series> lines, const graph_options& options);

struct distribution {
	std::string_view Name;
	color Color = 0;
	const app::delay_histogram* Histogram = nullptr;
};

void DelayHistogram(ui& context, const rect& area, std::string_view name, std::string_view title, std::span<const distribution> sets);

} // namespace gui
