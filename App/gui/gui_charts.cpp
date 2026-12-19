#include "gui_charts.h"

#include <algorithm>
#include <cmath>
#include <cstdio>
#include <limits>

namespace gui {

std::string FormatValue(double value, const graph_options& options) {
	if (options.Kind == value_kind::RATE) return FormatRate(value);
	if (options.Kind == value_kind::BYTES) return FormatBytes(value);
	std::string text = FormatNumber(value, options.Decimals);
	if (!options.Unit.empty()) {
		text += ' ';
		text += options.Unit;
	}
	return text;
}

std::string FormatDelay(double microseconds) {
	char text[32];
	if (microseconds < 1000) std::snprintf(text, sizeof(text), "%.0f \u00B5s", microseconds);
	else if (microseconds < 1e6) std::snprintf(text, sizeof(text), microseconds < 1e4 ? "%.2f ms" : "%.1f ms", microseconds / 1e3);
	else std::snprintf(text, sizeof(text), "%.2f s", microseconds / 1e6);
	return text;
}

static double NiceStep(double rough) {
	if (!(rough > 0)) return 1;
	const double power = std::pow(10.0, std::floor(std::log10(rough)));
	const double fraction = rough / power;
	const double nice = fraction <= 1 ? 1 : fraction <= 2 ? 2 : fraction <= 2.5 ? 2.5 : fraction <= 5 ? 5 : 10;
	return nice * power;
}

static std::string AxisLabel(double value, double step, const graph_options& options) {
	if (options.Kind != value_kind::NUMBER) return FormatValue(value, options);
	const int32_t decimals = step >= 1 ? 0 : std::min(6, static_cast<int32_t>(std::ceil(-std::log10(step))));
	return FormatNumber(value, decimals);
}

void LineGraph(ui& context, const rect& area, std::string_view name, std::string_view title, const std::vector<float>& times,
	std::span<const series> lines, const graph_options& options) {
	canvas& target = context.Canvas();
	const theme& colors = context.Colors();
	font_set& fonts = context.Fonts();
	const float radius = static_cast<float>(context.Px(8));
	target.FillRounded(area, radius, colors.Surface);
	target.FrameRounded(area, radius, colors.Border, std::max(1.0f, context.Scale()));
	context.PushId(name);

	rect inner = area.Shrink(context.Px(12));
	const rect header = inner.TakeTop(context.Px(20), context.Px(2));
	target.Text(fonts.Heading, header, title, colors.Text);

	// The legend: each line's name and last value; clicked, it hides the line.
	const rect legend = inner.TakeTop(context.Px(18), context.Px(6));
	std::vector<bool> isShown(lines.size(), true);
	int32_t x = legend.X;
	for (size_t index = 0; index < lines.size(); ++index) {
		const series& line = lines[index];
		float& hidden = context.State(context.Id(line.Name));
		isShown[index] = hidden == 0;
		std::string text(line.Name);
		if (!times.empty() && line.Values != nullptr && !line.Values->empty() && !std::isnan(line.Values->back())) {
			text += "  " + FormatValue(line.Values->back(), options);
		}
		const int32_t width = context.Px(14) + static_cast<int32_t>(fonts.Small.Measure(text)) + context.Px(14);
		if (x + width - context.Px(14) > legend.Right()) break;
		const rect item{ x, legend.Y, width - context.Px(8), legend.H };
		if (context.IsClicked(item, context.Id(std::string(line.Name) + "#legend"))) hidden = hidden == 0 ? 1.0f : 0.0f;
		if (context.IsHovered(item)) context.SetCursor(cursor_shape::HAND);
		const color dot = isShown[index] ? line.Color : colors.Grid;
		target.Circle(static_cast<float>(x + context.Px(5)), static_cast<float>(legend.Y) + static_cast<float>(legend.H) / 2,
			static_cast<float>(context.Px(4)), dot);
		target.Text(fonts.Small, { x + context.Px(14), legend.Y, width - context.Px(14), legend.H }, text,
			isShown[index] ? colors.Text : colors.TextDim);
		x += width;
	}

	rect plot = inner;
	const rect timeLabels = plot.TakeBottom(context.Px(16), context.Px(2));
	const rect valueLabels = plot.TakeLeft(context.Px(64), context.Px(6));
	if (plot.IsEmpty()) {
		context.PopId();
		return;
	}
	const float window = std::max(1.0f, options.WindowSeconds);
	const size_t end = times.size();
	size_t start = static_cast<size_t>(std::lower_bound(times.begin(), times.end(), -window) - times.begin());
	if (start > 0) --start;

	double low = std::numeric_limits<double>::infinity(), high = -low;
	for (size_t index = 0; index < lines.size(); ++index) {
		if (!isShown[index] || lines[index].Values == nullptr) continue;
		const std::vector<float>& values = *lines[index].Values;
		for (size_t at = start; at < end && at < values.size(); ++at) {
			if (std::isnan(values[at])) continue;
			low = std::min(low, static_cast<double>(values[at]));
			high = std::max(high, static_cast<double>(values[at]));
		}
	}
	const bool hasData = low <= high;
	if (!hasData) low = 0, high = 1;
	if (options.IsZeroBased) low = std::min(low, 0.0), high = std::max(high, 0.0);
	if (high - low < 1e-9) {
		const double margin = std::max(std::abs(high) * 0.1, options.Kind == value_kind::NUMBER ? 1.0 : 1000.0);
		if (options.IsZeroBased && low >= 0) high += margin;
		else low -= margin, high += margin;
	}
	const double factor = options.Kind == value_kind::RATE ? 8 : 1;
	const double step = NiceStep((high - low) * factor / 4) / factor;
	const double bottom = std::floor(low / step) * step;
	double top = std::ceil(high / step) * step;
	if (top <= bottom) top = bottom + step;

	auto yOf = [&](double value) {
		return static_cast<float>(plot.Bottom()) - static_cast<float>((value - bottom) / (top - bottom)) * static_cast<float>(plot.H);
	};
	auto xOf = [&](float time) { return static_cast<float>(plot.Right()) + time / window * static_cast<float>(plot.W); };

	const int32_t thin = std::max(1, context.Px(1));
	for (double value = bottom; value <= top + step * 0.5; value += step) {
		const int32_t y = static_cast<int32_t>(yOf(value));
		target.Fill({ plot.X, y, plot.W, thin }, colors.Grid);
		const int32_t labelHeight = static_cast<int32_t>(fonts.Small.LineHeight());
		target.Text(fonts.Small, { valueLabels.X, y - labelHeight / 2, valueLabels.W, labelHeight }, AxisLabel(value, step, options),
			colors.TextDim, align::RIGHT);
	}
	static constexpr float TimeSteps[] = { 5, 10, 15, 30, 60, 120, 300, 600 };
	float timeStep = TimeSteps[std::size(TimeSteps) - 1];
	for (float candidate : TimeSteps) {
		if (candidate >= window / 6) {
			timeStep = candidate;
			break;
		}
	}
	for (float time = 0; time >= -window - 0.01f; time -= timeStep) {
		const int32_t at = static_cast<int32_t>(xOf(time));
		target.Fill({ at, plot.Y, thin, plot.H }, colors.Grid);
		char label[16];
		if (time == 0) std::snprintf(label, sizeof(label), "now");
		else if (timeStep >= 60) std::snprintf(label, sizeof(label), "-%.0fm", -time / 60);
		else std::snprintf(label, sizeof(label), "-%.0fs", -time);
		const int32_t width = context.Px(40);
		target.Text(fonts.Small, { std::clamp(at - width / 2, plot.X - width / 2, plot.Right() - width), timeLabels.Y, width, timeLabels.H },
			label, colors.TextDim, time == 0 ? align::RIGHT : align::CENTER);
	}

	target.PushClip(plot.Shrink(-thin));
	const float stroke = std::max(1.0f, 1.6f * context.Scale());
	for (size_t index = 0; index < lines.size(); ++index) {
		if (!isShown[index] || lines[index].Values == nullptr) continue;
		const std::vector<float>& values = *lines[index].Values;
		const color tint = lines[index].Color;
		const size_t last = std::min(end, values.size());
		if (last > start && (last - start) > static_cast<size_t>(plot.W) * 2) {
			// More points than pixels: per column, the range of values and a line through their means.
			int32_t column = INT32_MIN;
			float columnLow = 0, columnHigh = 0, sum = 0, previousX = 0, previousY = 0;
			uint32_t count = 0;
			bool hasPrevious = false;
			auto flush = [&]() {
				if (count == 0) return;
				const float px = static_cast<float>(column) + 0.5f;
				const float mean = sum / static_cast<float>(count);
				target.Line(px, yOf(columnLow), px, yOf(columnHigh), WithAlpha(tint, 0x90), stroke * 0.75f);
				if (hasPrevious) target.Line(previousX, previousY, px, yOf(mean), tint, stroke);
				previousX = px;
				previousY = yOf(mean);
				hasPrevious = true;
				count = 0;
			};
			for (size_t at = start; at < last; ++at) {
				if (std::isnan(values[at])) {
					flush();
					hasPrevious = false;
					continue;
				}
				const int32_t here = static_cast<int32_t>(xOf(times[at]));
				if (here != column) {
					flush();
					column = here;
					columnLow = columnHigh = sum = values[at];
					count = 1;
					continue;
				}
				columnLow = std::min(columnLow, values[at]);
				columnHigh = std::max(columnHigh, values[at]);
				sum += values[at];
				++count;
			}
			flush();
		} else {
			for (size_t at = start + 1; at < last; ++at) {
				if (std::isnan(values[at]) || std::isnan(values[at - 1])) continue;
				target.Line(xOf(times[at - 1]), yOf(values[at - 1]), xOf(times[at]), yOf(values[at]), tint, stroke);
			}
		}
	}
	target.PopClip();

	if (!hasData) {
		target.Text(fonts.Text, plot, times.empty() ? "No data yet" : "Nothing to show", colors.TextDim, align::CENTER);
	} else if (context.IsHovered(plot) && end > start) {
		const float time = (context.Input().MouseX - static_cast<float>(plot.Right())) / static_cast<float>(plot.W) * window;
		size_t nearest = static_cast<size_t>(std::lower_bound(times.begin() + static_cast<ptrdiff_t>(start), times.end(), time) - times.begin());
		if (nearest >= end) nearest = end - 1;
		if (nearest > start && std::abs(times[nearest - 1] - time) < std::abs(times[nearest] - time)) --nearest;
		const float px = xOf(times[nearest]);
		target.Fill({ static_cast<int32_t>(px), plot.Y, thin, plot.H }, WithAlpha(colors.TextDim, 0xA0));
		char when[32];
		std::snprintf(when, sizeof(when), "%.1f s ago", -times[nearest]);
		std::string tip = when;
		for (size_t index = 0; index < lines.size(); ++index) {
			if (!isShown[index] || lines[index].Values == nullptr || nearest >= lines[index].Values->size()) continue;
			const float value = (*lines[index].Values)[nearest];
			if (std::isnan(value)) continue;
			target.Circle(px, yOf(value), static_cast<float>(context.Px(3.5f)), lines[index].Color);
			tip += '\n';
			tip += lines[index].Name;
			tip += ": " + FormatValue(value, options);
		}
		context.Tooltip(std::move(tip));
	}
	context.PopId();
}

void DelayHistogram(ui& context, const rect& area, std::string_view name, std::string_view title, std::span<const distribution> sets) {
	canvas& target = context.Canvas();
	const theme& colors = context.Colors();
	font_set& fonts = context.Fonts();
	using histogram = app::delay_histogram;
	const float radius = static_cast<float>(context.Px(8));
	target.FillRounded(area, radius, colors.Surface);
	target.FrameRounded(area, radius, colors.Border, std::max(1.0f, context.Scale()));
	context.PushId(name);
	rect inner = area.Shrink(context.Px(12));
	target.Text(fonts.Heading, inner.TakeTop(context.Px(20), context.Px(2)), title, colors.Text);

	uint32_t first = histogram::BucketCount, last = 0;
	double highest = 0;
	for (const distribution& set : sets) {
		const rect row = inner.TakeTop(context.Px(17));
		target.Circle(static_cast<float>(row.X + context.Px(5)), static_cast<float>(row.Y) + static_cast<float>(row.H) / 2,
			static_cast<float>(context.Px(4)), set.Color);
		std::string text(set.Name);
		if (set.Histogram != nullptr && set.Histogram->Count() > 0) {
			const histogram& values = *set.Histogram;
			text += "   p50 " + FormatDelay(values.PercentileUs(0.5)) + "   p95 " + FormatDelay(values.PercentileUs(0.95)) + "   p99 "
				+ FormatDelay(values.PercentileUs(0.99)) + "   (" + FormatNumber(static_cast<double>(values.Count()), 0) + ")";
			for (uint32_t index = 0; index < histogram::BucketCount; ++index) {
				const uint64_t count = values.Bucket(index);
				if (count == 0) continue;
				first = std::min(first, index);
				last = std::max(last, index);
				highest = std::max(highest, static_cast<double>(count) / static_cast<double>(values.Count()));
			}
		}
		target.Text(fonts.Small, { row.X + context.Px(14), row.Y, row.W - context.Px(14), row.H }, text, colors.Text);
	}
	inner.TakeTop(context.Px(6));
	rect plot = inner;
	const rect delayLabels = plot.TakeBottom(context.Px(16), context.Px(2));
	const rect shareLabels = plot.TakeLeft(context.Px(40), context.Px(6));
	if (plot.IsEmpty()) {
		context.PopId();
		return;
	}
	if (first > last) {
		target.Text(fonts.Text, plot, "No echoes yet", colors.TextDim, align::CENTER);
		context.PopId();
		return;
	}
	uint32_t low = first > 3 ? first - 3 : 0;
	uint32_t high = std::min(histogram::BucketCount - 1, last + 3);
	while (high - low < 24) {
		if (low > 0) --low;
		if (high + 1 < histogram::BucketCount) ++high;
		if (low == 0 && high + 1 == histogram::BucketCount) break;
	}
	const uint32_t bucketCount = high - low + 1;
	const double step = NiceStep(highest * 100 / 4);
	const double top = std::max(step, std::ceil(highest * 100 / step) * step);
	auto xOf = [&](uint32_t bucket) {
		return plot.X + static_cast<int32_t>(static_cast<int64_t>(plot.W) * (bucket - low) / bucketCount);
	};
	const int32_t thin = std::max(1, context.Px(1));
	for (double share = 0; share <= top + step * 0.5; share += step) {
		const int32_t y = plot.Bottom() - static_cast<int32_t>(share / top * plot.H);
		target.Fill({ plot.X, y, plot.W, thin }, colors.Grid);
		const int32_t labelHeight = static_cast<int32_t>(fonts.Small.LineHeight());
		target.Text(fonts.Small, { shareLabels.X, y - labelHeight / 2, shareLabels.W, labelHeight }, FormatNumber(share, step < 1 ? 1 : 0) + "%",
			colors.TextDim, align::RIGHT);
	}
	for (uint32_t bucket = (low + histogram::BucketsPerDecade - 1) / histogram::BucketsPerDecade * histogram::BucketsPerDecade; bucket <= high;
		 bucket += histogram::BucketsPerDecade) {
		const int32_t at = xOf(bucket);
		target.Fill({ at, plot.Y, thin, plot.H }, colors.Grid);
		const int32_t width = context.Px(56);
		target.Text(fonts.Small, { at - width / 2, delayLabels.Y, width, delayLabels.H }, FormatDelay(histogram::BucketStartUs(bucket)),
			colors.TextDim, align::CENTER);
	}
	for (const distribution& set : sets) {
		if (set.Histogram == nullptr || set.Histogram->Count() == 0) continue;
		const double total = static_cast<double>(set.Histogram->Count());
		for (uint32_t bucket = low; bucket <= high; ++bucket) {
			const double share = static_cast<double>(set.Histogram->Bucket(bucket)) / total * 100;
			if (share <= 0) continue;
			const int32_t left = xOf(bucket), right = std::max(left + 1, xOf(bucket + 1) - thin);
			const int32_t height = std::max(thin, static_cast<int32_t>(share / top * plot.H));
			target.Fill({ left, plot.Bottom() - height, right - left, height }, WithAlpha(set.Color, 0x58));
			target.Fill({ left, plot.Bottom() - height, right - left, std::max(thin, context.Px(2)) }, set.Color);
		}
	}
	if (context.IsHovered(plot)) {
		const uint32_t bucket = std::min(high, low + static_cast<uint32_t>((context.Input().MouseX - static_cast<float>(plot.X)) * static_cast<float>(bucketCount) / static_cast<float>(plot.W)));
		const int32_t left = xOf(bucket);
		target.Fill({ left, plot.Y, std::max(thin, xOf(bucket + 1) - left), plot.H }, WithAlpha(colors.TextDim, 0x30));
		std::string tip = FormatDelay(histogram::BucketStartUs(bucket)) + " to " + FormatDelay(histogram::BucketStartUs(bucket + 1));
		for (const distribution& set : sets) {
			if (set.Histogram == nullptr || set.Histogram->Count() == 0) continue;
			char share[32];
			std::snprintf(share, sizeof(share), "%.2f%%", static_cast<double>(set.Histogram->Bucket(bucket)) / static_cast<double>(set.Histogram->Count()) * 100);
			tip += '\n';
			tip += set.Name;
			tip += ": ";
			tip += share;
		}
		context.Tooltip(std::move(tip));
	}
	context.PopId();
}

} // namespace gui
