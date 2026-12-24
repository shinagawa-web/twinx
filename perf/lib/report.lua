-- Prints wrk's results as one JSON line, after wrk's own report. Latencies are in microseconds.
local ffi = require("ffi")
ffi.cdef("typedef struct { uint64_t count, limit, min, max; uint64_t data[]; } wrk_stats;")

local function uncorrected_p99(latency, summary)
  local connections = tonumber(os.getenv("WRK_CONNECTIONS"))
  if not connections or summary.requests == 0 then return nil end
  local stats = ffi.cast("wrk_stats **", latency)[0]
  local min, max = tonumber(stats.min), tonumber(stats.max)
  local counts = ffi.new("double[?]", max + 1)
  for i = min, max do counts[i] = tonumber(stats.data[i]) end
  for i = 0, min - 1 do counts[i] = tonumber(stats.data[i]) end
  local each = math.floor(summary.requests / connections)
  if each > 0 then
    local interval = math.floor(summary.duration / each)
    for n = max, interval * 2, -1 do
      local count = counts[n]
      if count < 0 then return nil end
      if count > 0 then
        for m = n - interval, interval + 1, -interval do counts[m] = counts[m] - count end
      end
    end
  end
  local total = 0
  for i = 0, max do
    if counts[i] < 0 then return nil end
    total = total + counts[i]
  end
  if total > summary.requests or total < summary.requests - summary.errors.timeout then return nil end
  local rank, seen = math.floor(0.99 * total + 1), 0
  for i = 0, max do
    seen = seen + counts[i]
    if seen >= rank then return i end
  end
  return max
end

done = function(summary, latency, requests)
  local e = summary.errors
  local uncorrected = uncorrected_p99(latency, summary)
  local dist = {}
  for _, p in ipairs({1, 10, 25, 50, 75, 90, 95, 97, 98, 98.5, 99, 99.5, 99.9, 99.99}) do
    dist[#dist + 1] = string.format('[%g,%d]', p, latency:percentile(p))
  end
  io.write(string.format(
    '{"dist":[' .. table.concat(dist, ",") .. '],"requests":%d,"duration_us":%d,"bytes":%d,"connect_errors":%d,"read_errors":%d,' ..
    '"write_errors":%d,"bad_status":%d,"timeouts":%d,"p50_us":%d,"p90_us":%d,"p99_us":%d,' ..
    '"p99_uncorrected_us":%s,"max_us":%d}\n',
    summary.requests, summary.duration, summary.bytes, e.connect, e.read, e.write, e.status, e.timeout,
    latency:percentile(50), latency:percentile(90), latency:percentile(99),
    uncorrected and string.format("%d", uncorrected) or "null", latency.max))
end
