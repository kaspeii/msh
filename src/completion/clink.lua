-- Connects Clink's CMD match generator to msh's dynamic completion engine.
local generator = clink.generator(10)

-- Returns the command word index only when completing an argument of msh.
local function command_index(line)
    local index = line:getcommandwordindex()
    if index < 1 or index >= line:getwordcount() then
        return nil
    end
    local name = line:getword(index):lower()
    if name == "msh" or name == "msh.exe" then
        return index
    end
end

-- Keep the typed prefix because it informs msh which kinds of matches to return.
function generator:getwordbreakinfo(line)
    if command_index(line) then
        return 0, #line:getendword()
    end
end

-- Sends words through stdin, so quotes and CMD metacharacters remain data.
-- Leave filename completion available when msh has no contextual matches.
function generator:generate(line, builder)
    local index = command_index(line)
    local last = line:getwordcount()
    if not index or line:getwordinfo(last).redir then
        return false
    end

    local words = {}
    for i = index + 1, last do
        if not line:getwordinfo(i).redir then
            words[#words + 1] = line:getword(i)
        end
    end

    local output, input = io.popenrw("msh.exe __complete --stdin 2>nul", "b")
    if not output then
        return false
    end
    input:write(table.concat(words, "\0"), "\0")
    input:close()
    local found = false
    for match in output:lines() do
        builder:addmatch(match, "word")
        found = true
    end
    output:close()
    return found
end
