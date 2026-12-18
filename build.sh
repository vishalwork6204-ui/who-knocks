#!/bin/sh
# Builds the Who Knocks program from src/.
cd "$(dirname "$0")" && swiftc -O -swift-version 5 src/*.swift -o whoknocks.new && codesign -f -s - --identifier com.local.whoknocks whoknocks.new 2>/dev/null && mv whoknocks.new whoknocks && echo built
