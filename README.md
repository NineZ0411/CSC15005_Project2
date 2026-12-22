Chạy trong terminal:
'
$env:Path = "C:\msys64\ucrt64\bin;" + $env:Path
cmake -S . -B build -G Ninja
cmake --build build
ctest --test-dir build --output-on-failure
'
