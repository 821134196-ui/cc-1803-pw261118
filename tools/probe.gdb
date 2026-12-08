set pagination off
set confirm off
set print thread-events off
set detach-on-fork off
set schedule-multiple on
break *0x401620
commands
silent
printf "TICK pid=%d ", $_pid
x/6uw 0x404080
continue
end
run edge
quit
