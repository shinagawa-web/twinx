local threads = 0

setup = function(thread)
  thread:set("parsed_by_wrk", threads == 0)
  threads = threads + 1
end

local requests, at = {}, 0

init = function()
  plain = wrk.format()
  for i = 1, 250 do
    requests[i] = string.format("PROXY TCP4 203.0.113.%d 192.0.2.10 %d 443\r\n", i, 40000 + i) .. plain
  end
end

request = function()
  if parsed_by_wrk then
    parsed_by_wrk = false
    return plain
  end
  at = at % #requests + 1
  return requests[at]
end

dofile("/perf/report.lua")
