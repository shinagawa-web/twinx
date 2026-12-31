local Drop = { id = "drop request body", flags = filter.FLT_CFG_FL_HTX }
Drop.__index = Drop

function Drop:new()
    return setmetatable({}, Drop)
end

function Drop:start_analyze(txn, channel)
    if not channel:is_resp() then
        filter.register_data_filter(self, channel)
    end
end

function Drop:http_payload(txn, message)
    message:remove()
end

core.register_filter("drop", Drop, function(filter, args)
    return filter
end)
