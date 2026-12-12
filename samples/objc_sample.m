#import <Foundation/Foundation.h>

@interface BunkaiCounter : NSObject
@property(nonatomic) NSInteger value;
+ (instancetype)counter;
- (NSInteger)add:(NSInteger)amount;
@end

@implementation BunkaiCounter
+ (instancetype)counter {
    return [self new];
}

- (NSInteger)add:(NSInteger)amount {
    self.value += amount;
    return self.value;
}
@end

int main(int argc, char **argv) {
    @autoreleasepool {
        BunkaiCounter *counter = [BunkaiCounter counter];
        return [counter add:argc] != argc;
    }
}
