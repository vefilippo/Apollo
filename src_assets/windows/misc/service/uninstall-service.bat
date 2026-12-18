@echo off
setlocal enabledelayedexpansion

set "SERVICE_CONFIG_DIR=%LOCALAPPDATA%\SudoMaker\Apollo"
set "SERVICE_CONFIG_FILE=%SERVICE_CONFIG_DIR%\service_start_type.txt"

rem Save the current service start type to a file if the service exists
sc qc ApolloService >nul 2>&1
if %ERRORLEVEL%==0 (
    if not exist "%SERVICE_CONFIG_DIR%\" mkdir "%SERVICE_CONFIG_DIR%\"

    rem Get the start type
    for /f "tokens=3" %%i in ('sc qc ApolloService ^| findstr /C:"START_TYPE"') do (
        set "CURRENT_START_TYPE=%%i"
    )

    rem Set the content to write
    if "!CURRENT_START_TYPE!"=="2" (
        sc qc ApolloService | findstr /C:"(DELAYED)" >nul
        if !ERRORLEVEL!==0 (
            set "CONTENT=2-delayed"
        ) else (
            set "CONTENT=2"
        )
    ) else if "!CURRENT_START_TYPE!" NEQ "" (
        set "CONTENT=!CURRENT_START_TYPE!"
    ) else (
        set "CONTENT=unknown"
    )

    rem Write content to file
    echo !CONTENT!> "%SERVICE_CONFIG_FILE%"
)

rem Stop and delete the legacy SunshineSvc service
net stop sunshinesvc
sc delete sunshinesvc

rem Stop and delete the new ApolloService service
net stop ApolloService
sc delete ApolloService

rem sc delete only marks the service for deletion while it is still stopping or a handle to it
rem is open. Wait (up to 30 seconds) until it is really gone, so that an install running right
rem after this one (an upgrade) does not reconfigure a service that is about to disappear.
set /a DELETE_WAIT=0
:wait_for_delete
sc query ApolloService > nul 2>&1
if !ERRORLEVEL!==1060 goto deleted
if !DELETE_WAIT! GEQ 30 goto deleted
set /a DELETE_WAIT+=1
ping -n 2 127.0.0.1 > nul
goto wait_for_delete
:deleted
