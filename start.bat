@echo off
REM Start Firebase Emulators and Website
echo Starting Firebase Emulators and Development Server...

REM Start Firebase Emulators in a new window with data persistence
start cmd /k "firebase emulators:start --only auth,firestore --import=./emulator-data --export-on-exit"

REM Wait a moment for Firebase to start
timeout /t 3 /nobreak

REM Start the development server in another new window
start cmd /k "npm run dev"

echo.
echo Firebase Emulators and Dev Server are starting in separate windows
pause
