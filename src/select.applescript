-- Arguments are data supplied separately by the launcher.
on run argv
    set scopeMessage to item 1 of argv
    if (count argv) is 1 then
        set chosen to choose folder with prompt ("GRAI — Choose one Java or TypeScript project. " & scopeMessage)
        return POSIX path of chosen
    end if
    set candidate to item 2 of argv
    set promptText to "Analyze this project?" & return & return & candidate & return & return & scopeMessage
    set reply to display dialog promptText with title "GRAI" buttons {"Cancel", "Analyze"} default button "Cancel" cancel button "Cancel" giving up after 85
    if gave up of reply then error number -128
    if button returned of reply is not "Analyze" then error number -128
    return "approved"
end run
