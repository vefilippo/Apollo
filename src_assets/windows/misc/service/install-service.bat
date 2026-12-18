@echo off
setlocal enabledelayedexpansion

rem Get sunshine root directory
for %%I in ("%~dp0\..") do set "ROOT_DIR=%%~fI"

set SERVICE_NAME=ApolloService
set "SERVICE_BIN=%ROOT_DIR%\tools\sunshinesvc.exe"
set "SERVICE_CONFIG_DIR=%LOCALAPPDATA%\SudoMaker\Apollo"
set "SERVICE_CONFIG_FILE=%SERVICE_CONFIG_DIR%\service_start_type.txt"

rem Set service to demand start. It will be changed to auto later if the user selected that option.
set SERVICE_START_TYPE=demand

rem Remove the legacy SunshineSvc service
net stop sunshinesvc
sc delete sunshinesvc

rem An uninstall that ran just before (e.g. the previous version's, during an upgrade) may have
rem only marked ApolloService for deletion, because it was still stopping or a handle to it was
rem open. "sc config" then fails with 1072 and SCM deletes the service later, leaving none.
rem Wait for such a pending deletion to finish so the service is created fresh below.
rem (ping is used for the delay because "timeout" fails without an interactive console.)
set /a DELETE_WAIT=0
:wait_for_pending_delete
sc qc %SERVICE_NAME% > nul 2>&1
if not !ERRORLEVEL!==0 goto check_existing_service
sc description %SERVICE_NAME% "Apollo is a self-hosted game stream host for Moonlight." > nul 2>&1
if not !ERRORLEVEL!==1072 goto check_existing_service
if !DELETE_WAIT! GEQ 30 (
    echo %SERVICE_NAME% is still marked for deletion after 30 seconds
    goto check_existing_service
)
if !DELETE_WAIT!==0 echo Waiting for the pending deletion of %SERVICE_NAME% to finish...
set /a DELETE_WAIT+=1
ping -n 2 127.0.0.1 > nul
goto wait_for_pending_delete

:check_existing_service
rem Check if ApolloService already exists
sc qc %SERVICE_NAME% > nul 2>&1
if %ERRORLEVEL%==0 (
    rem Stop the existing service if running
    net stop %SERVICE_NAME%

    rem Reconfigure the existing service
    set SC_CMD=config
) else (
    rem Create a new service
    set SC_CMD=create
)

rem Check if we have a saved start type from previous installation
if exist "%SERVICE_CONFIG_FILE%" (
    rem Debug output file content
    type "%SERVICE_CONFIG_FILE%"

    rem Read the saved start type
    for /f "usebackq delims=" %%a in ("%SERVICE_CONFIG_FILE%") do (
        set "SAVED_START_TYPE=%%a"
    )

    echo Raw saved start type: [!SAVED_START_TYPE!]

    rem Check start type
    if "!SAVED_START_TYPE!"=="2-delayed" (
        set SERVICE_START_TYPE=delayed-auto
    ) else if "!SAVED_START_TYPE!"=="2" (
        set SERVICE_START_TYPE=auto
    ) else if "!SAVED_START_TYPE!"=="3" (
        set SERVICE_START_TYPE=demand
    ) else if "!SAVED_START_TYPE!"=="4" (
        set SERVICE_START_TYPE=disabled
    )

    del "%SERVICE_CONFIG_FILE%"
)

echo Setting service start type set to: [!SERVICE_START_TYPE!]

rem Run the sc command to create/reconfigure the service
sc %SC_CMD% %SERVICE_NAME% binPath= "\"%SERVICE_BIN%\"" start= %SERVICE_START_TYPE% DisplayName= "Apollo Service"

rem Set the description of the service
sc description %SERVICE_NAME% "Apollo is a self-hosted game stream host for Moonlight."

rem Start the new service
net start %SERVICE_NAME%
