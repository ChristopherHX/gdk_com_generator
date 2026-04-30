cmake_minimum_required(VERSION 3.20)

project(gdk_com_generator LANGUAGES CXX)

set(CMAKE_CXX_STANDARD 20)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)

add_executable(gdk-com-generator
    src/main.cpp
)

target_include_directories(gdk-com-generator
    PRIVATE
        include
)

target_compile_definitions(gdk-com-generator
    PRIVATE
        GDK_GENERATOR_SOURCE_DIR="${CMAKE_SOURCE_DIR}"
)
