local first, asked = os.getenv("WRK_FIRST"), 0
request = function()
  asked = asked + 1
  if asked <= 64 then return wrk.format(nil, first) end
  return wrk.format()
end
dofile("/perf/report.lua")
