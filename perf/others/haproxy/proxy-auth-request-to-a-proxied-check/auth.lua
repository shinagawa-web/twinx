local function check(txn)
    local headers = txn.http:req_get_headers()
    headers["host"] = { [0] = "backend" }
    headers["content-length"] = nil
    headers["transfer-encoding"] = nil
    headers["connection"] = nil
    headers["x-original-uri"] = { [0] = txn.sf:pathq() }
    local answer = core.httpclient():head{ url = "http://127.0.0.1:8090/vary", headers = headers }
    txn:set_var("txn.status", answer.status)
    local vary = answer.headers and answer.headers["vary"]
    if vary then
        txn:set_var("txn.checked", vary[0])
    end
end

core.register_action("check", { "http-req" }, check, 0)
