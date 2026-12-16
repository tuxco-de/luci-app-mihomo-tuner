-- Shared helpers for Mihomo Tuner Lua backend scripts (Lua 5.1 compatible)

local ok_nixio, nixio = pcall(require, "nixio")
local ok_fs, nfs = pcall(require, "nixio.fs")

local M = {}

function M.shell_quote(s)
    return "'" .. tostring(s or ""):gsub("'", "'\\''") .. "'"
end

-- Portable os.execute exit-0 check (Lua 5.1 returns 0; Lua 5.2+ returns true)
function M.exec_ok(cmd)
    local r = os.execute(cmd)
    return (r == 0 or r == true)
end

local pid_seq = 0
function M.get_self_pid()
    if ok_nixio and nixio and nixio.getpid then
        return tostring(nixio.getpid())
    end
    pid_seq = pid_seq + 1
    return tostring(os.time()) .. "_" .. tostring(pid_seq)
end

function M.file_stat(path)
    if ok_fs and nfs and nfs.stat then
        return nfs.stat(path)
    end
    if ok_nixio and nixio and nixio.fs and nixio.fs.stat then
        return nixio.fs.stat(path)
    end
    return nil
end

function M.is_private_or_reserved_ip(ip)
    if type(ip) ~= "string" or ip == "" then return true end
    local a, b, c, d = ip:match("^(%d+)%.(%d+)%.(%d+)%.(%d+)$")
    if a and b and c and d then
        a, b, c, d = tonumber(a), tonumber(b), tonumber(c), tonumber(d)
        if a > 255 or b > 255 or c > 255 or d > 255 then return true end
        if a == 0 or a == 10 or a == 127 or a >= 224 then return true end
        if a == 100 and b >= 64 and b <= 127 then return true end -- CGNAT
        if a == 169 and b == 254 then return true end -- Link-local
        if a == 172 and b >= 16 and b <= 31 then return true end -- RFC1918
        if a == 192 and b == 168 then return true end -- RFC1918
        if a == 198 and (b == 18 or b == 19) then return true end -- Fake-IP / benchmark
        if a == 198 and b == 51 and c == 100 then return true end -- TEST-NET-2
        if a == 203 and b == 0 and c == 113 then return true end -- TEST-NET-3
        if a == 192 and b == 0 and c == 2 then return true end -- TEST-NET-1
        return false
    end
    local lip = ip:lower()
    if not lip:find(":") then return true end
    if lip == "::1" or lip == "::" or lip:match("^fe[89ab]") or lip:match("^fc") or lip:match("^fd") or lip:match("^ff") then
        return true
    end
    return false
end

function M.sanitize_domain(raw)
    if type(raw) ~= "string" then return nil end
    local d = raw:lower():gsub("^%s+", ""):gsub("%s+$", ""):gsub("%.$", "")
    if #d < 4 or #d > 253 or d:find("[^%w%.-]") then return nil end
    if d:match("^%d+%.%d+%.%d+%.%d+$") then return nil end
    if not d:match("^[a-z0-9][a-z0-9%-%.]*%.[a-z][a-z0-9%-]+$") then return nil end
    if d:find("%.%.") then return nil end
    if d:match("%.lan$") or d:match("%.local$") or d:match("%.internal$") or d:match("%.arpa$") or d:match("%.invalid$") then
        return nil
    end
    return d
end

function M.sanitize_ip(raw)
    if type(raw) ~= "string" then return nil end
    local ip = raw:gsub("^%s+", ""):gsub("%s+$", "")
    if ip == "" or not ip:match("^[0-9a-fA-F%.:]+$") then return nil end
    if M.is_private_or_reserved_ip(ip) then return nil end
    return ip
end

-- Parse Mihomo info & warning log payloads for MATCH/FINAL hits
-- Info example:    "[TCP] 100.65.165.194:49866 --> www.nodeseek.com:443 match Match using DIRECT"
-- Warning example: "[TCP] dial 🐟 漏网之鱼 (match Match/) 192.168.100.171:55608 --> noint.net:443 error: dial tcp ... i/o timeout"
function M.parse_match_payload(payload)
    if type(payload) ~= "string" then return nil end
    local dst = payload:match("%-%->%s+([^%s]+)%s+[Mm][Aa][Tt][Cc][Hh]%s+[Mm][Aa][Tt][Cc][Hh]")
        or payload:match("%-%->%s+([^%s]+)%s+[Mm][Aa][Tt][Cc][Hh]%s+[Ff][Ii][Nn][Aa][Ll]")
        or payload:match("%([Mm][Aa][Tt][Cc][Hh]%s+[Mm][Aa][Tt][Cc][Hh][^%)]*%).-%-%->%s+([^%s]+)")
        or payload:match("%([Mm][Aa][Tt][Cc][Hh]%s+[Ff][Ii][Nn][Aa][Ll][^%)]*%).-%-%->%s+([^%s]+)")
    if not dst or dst == "" then return nil end

    local host, port_str
    host, port_str = dst:match("^%[([^%]]+)%]:(%d+)$")
    if not host then
        host, port_str = dst:match("^(.+):(%d+)$")
    end
    if not host then
        host = dst
        port_str = "443"
    end

    local port_num = tonumber(port_str) or 443
    local dom = M.sanitize_domain(host)
    if dom then
        return "domain", dom, port_num
    end
    local ip = M.sanitize_ip(host)
    if ip then
        return "ip", ip, port_num
    end
    return nil
end

function M.get_oc_api_info(uci)
    local port = uci and uci:get("openclash", "config", "cn_port") or "9090"
    if not tostring(port):match("^%d+$") then port = "9090" end
    local secret = uci and uci:get("openclash", "config", "dashboard_password") or ""
    return tostring(port), tostring(secret)
end

function M.get_runtime_yaml(uci)
    local p = io.popen("ps w 2>/dev/null | awk '/\\/clash / && /-f / {for(i=1;i<=NF;i++) if($i==\"-f\") {print $(i+1); exit}}'")
    if p then
        local out = (p:read("*a") or ""):gsub("%s+$", "")
        p:close()
        if out ~= "" then
            local f = io.open(out, "r")
            if f then f:close(); return out end
        end
    end
    local cfg = uci and uci:get("openclash", "config", "config_path") or ""
    if cfg ~= "" then
        local base = cfg:match("([^/]+)$")
        if base then
            local rt = "/etc/openclash/" .. base
            local f = io.open(rt, "r")
            if f then f:close(); return rt end
        end
    end
    return nil
end

-- Return a set of all subscription proxy server domains (lowercase) so MATCH-Guard never captures proxy nodes
function M.load_proxy_server_domains(uci)
    local cache_file = "/tmp/mt_oc_all_proxy_servers"
    local st = M.file_stat(cache_file)
    local now = os.time()
    local fresh = (st and st.mtime and (now - st.mtime) < 1800)

    if not fresh then
        local yaml = M.get_runtime_yaml(uci)
        if yaml then
            local p = io.popen("ruby /usr/share/mihomo_tuner/mt_openclash.rb discover " .. M.shell_quote(yaml) .. " 2>/dev/null")
            if p then
                local seen = {}
                local lines = {}
                for row in p:lines() do
                    local srv = row:match("^[^|]+|([^|]+)")
                    local dom = M.sanitize_domain(srv)
                    if dom and not seen[dom] then
                        seen[dom] = true
                        lines[#lines + 1] = dom
                    end
                end
                p:close()
                table.sort(lines)
                local tmp = cache_file .. ".tmp." .. M.get_self_pid()
                local wf = io.open(tmp, "w")
                if wf then
                    for _, d in ipairs(lines) do wf:write(d, "\n") end
                    wf:close()
                    os.rename(tmp, cache_file)
                end
                return seen
            end
        end
    end

    local set = {}
    local f = io.open(cache_file, "r")
    if f then
        for line in f:lines() do
            local dom = M.sanitize_domain(line)
            if dom then set[dom] = true end
        end
        f:close()
    end
    return set
end

-- Create a chmod-600 curl config file containing Authorization header so secret never appears in `ps`
function M.create_auth_curl_cfg(secret)
    if not secret or secret == "" then return nil end
    local cfg = "/tmp/.mt_api_auth_" .. M.get_self_pid() .. ".cfg"
    local f = io.open(cfg, "w")
    if not f then return nil end
    local esc_s = tostring(secret):gsub("\\", "\\\\"):gsub('"', '\\"'):gsub("[\r\n]", "")
    f:write('header = "Authorization: Bearer ' .. esc_s .. '"\n')
    f:close()
    os.execute("chmod 600 " .. M.shell_quote(cfg) .. " 2>/dev/null")
    return cfg
end

function M.api_request(uci, method, path, body, timeout)
    local port, secret = M.get_oc_api_info(uci)
    local base = "http://127.0.0.1:" .. port
    local auth_cfg = M.create_auth_curl_cfg(secret)
    local auth_arg = auth_cfg and ("-K " .. M.shell_quote(auth_cfg)) or ""
    local tmo = tostring(tonumber(timeout) or 4)

    local cmd = "curl -s -m " .. tmo .. " -X " .. M.shell_quote(method) .. " " .. auth_arg
    if body then
        cmd = cmd .. " -H 'Content-Type: application/json' -d " .. M.shell_quote(body)
    end
    cmd = cmd .. " -w '\\n__HTTP:%{http_code}' " .. M.shell_quote(base .. path) .. " 2>/dev/null"
    local p = io.popen(cmd)
    local raw = ""
    if p then
        raw = p:read("*a") or ""
        p:close()
    end
    if auth_cfg then os.remove(auth_cfg) end
    local code = tonumber(raw:match("__HTTP:(%d+)%s*$")) or 0
    local resp = raw:gsub("\n?__HTTP:%d+%s*$", "")
    return code, resp
end

function M.acquire_dir_lock(lock_dir, wait_sec)
    local pid_file = lock_dir .. "/pid"
    local deadline = os.time() + (tonumber(wait_sec) or 0)
    local reclaimed = false
    while true do
        if M.exec_ok("mkdir " .. M.shell_quote(lock_dir) .. " 2>/dev/null") then
            local wf = io.open(pid_file, "w")
            if wf then
                wf:write(M.get_self_pid())
                wf:close()
            end
            return true
        end

        local did_reclaim = false
        local rf = io.open(pid_file, "r")
        local old_pid = rf and (rf:read("*a") or ""):match("^(%d+)") or nil
        if rf then rf:close() end
        if old_pid then
            if not M.exec_ok("kill -0 " .. old_pid .. " 2>/dev/null") then
                os.remove(pid_file)
                if M.exec_ok("rmdir " .. M.shell_quote(lock_dir) .. " 2>/dev/null") then
                    did_reclaim = true
                end
            end
        else
            local st = M.file_stat(lock_dir)
            if st and st.mtime and (os.time() - st.mtime) > 5 then
                if M.exec_ok("rmdir " .. M.shell_quote(lock_dir) .. " 2>/dev/null") then
                    did_reclaim = true
                end
            end
        end

        if did_reclaim and not reclaimed then
            reclaimed = true
        elseif os.time() >= deadline then
            return false
        else
            os.execute("sleep 1")
        end
    end
end

function M.release_dir_lock(lock_dir)
    os.remove(lock_dir .. "/pid")
    os.execute("rmdir " .. M.shell_quote(lock_dir) .. " 2>/dev/null")
end

return M
