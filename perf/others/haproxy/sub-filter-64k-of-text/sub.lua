local Sub = { id = "replace text", flags = filter.FLT_CFG_FL_HTX }
Sub.__index = Sub

function Sub:new()
    return setmetatable({}, Sub)
end

function Sub:start_analyze(txn, channel)
    if channel:is_resp() then
        filter.register_data_filter(self, channel)
    end
end

function Sub:http_payload(txn, message)
    local data = message:body()
    if not data or #data == 0 then
        return
    end
    local held = 0
    if not message:eom() then
        for n = 3, 1, -1 do
            if data:sub(-n) == ("<li>"):sub(1, n) then
                held = n
                break
            end
        end
    end
    local ready = #data - held
    local text, found = data:sub(1, ready):gsub("<li>", '<li class="item">')
    if found > 0 then
        message:set(text, 0, ready)
    end
    return #text
end

core.register_filter("sub", Sub, function(filter, args)
    return filter
end)
