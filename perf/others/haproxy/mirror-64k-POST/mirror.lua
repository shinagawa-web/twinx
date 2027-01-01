local log = io.open("logs/mirror.log", "a")
log:setvbuf("full", 32768)

core.register_task(function()
    while true do
        core.sleep(1)
        log:flush()
    end
end)

local function given(value)
    return value and value ~= "" and value or "-"
end

local function send(request)
    local client = core.httpclient()
    local answer = client[request.method](client, { url = request.url, headers = request.headers, body = request.body })
    if answer.status == 200 then
        log:write(string.format('%s - - [%s] "%s" %d %d "%s" "%s"\n', request.client, os.date("!%d/%b/%Y:%H:%M:%S +0000"),
            request.line, answer.status, #(answer.body or ""), request.referer, request.agent))
    end
end

core.register_action("mirror", { "http-req" }, function(txn)
    local headers = txn.http:req_get_headers()
    headers["host"] = { [0] = "backend" }
    headers["connection"] = nil
    headers["transfer-encoding"] = nil
    local pathq = txn.sf:pathq()
    core.register_task(send, {
        url = "http://127.0.0.1:8090" .. pathq,
        method = txn.sf:method():lower(),
        headers = headers,
        body = txn.sf:req_body(),
        client = txn.sf:src(),
        line = txn.sf:method() .. " " .. pathq .. " HTTP/" .. txn.sf:req_ver(),
        referer = given(txn.sf:req_hdr("referer")),
        agent = given(txn.sf:req_hdr("user-agent")),
    })
end, 0)
