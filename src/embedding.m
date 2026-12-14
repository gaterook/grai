// Only the system's installed sentence embeddings are used. No models, URLs
// or file paths are accepted from the project.
#import <Foundation/Foundation.h>
#import <NaturalLanguage/NLEmbedding.h>

// Keep one instance per worker and language. Workers never need to share an
// encoder. The first metadata request selects the revision for this process.
static NLEmbedding *encoder(NSString *language, NSUInteger revision) API_AVAILABLE(macos(11.0));
static NLEmbedding *encoder(NSString *language, NSUInteger revision) {
    NSMutableDictionary *cache = NSThread.currentThread.threadDictionary;
    NSString *key = [@"com.grai.sentence." stringByAppendingString:language];
    NLEmbedding *model = cache[key];
    if (!model) {
        model = revision ? [NLEmbedding sentenceEmbeddingForLanguage:language revision:revision]
                         : [NLEmbedding sentenceEmbeddingForLanguage:language];
        if (model) cache[key] = model;
    }
    return model;
}

// A null output probes the local model. During encoding both the revision
// and exact float count must match the probe before getVector can write.
size_t grai_sentence_embedding(const uint8_t *lang, size_t langLen,
                               const uint8_t *text, size_t textLen,
                               float *output, size_t capacity, size_t *revision) {
    @autoreleasepool {
        @try {
            if (@available(macOS 11.0, *)) {
                NSString *language = [[NSString alloc] initWithBytes:lang length:langLen
                                                           encoding:NSUTF8StringEncoding];
                if (!language) return 0;
                NLEmbedding *model = encoder(language, *revision);
                if (!model || !model.revision || !model.dimension) return 0;
                if (!output) {
                    *revision = model.revision;
                    return model.dimension;
                }
                if (capacity != model.dimension || *revision != model.revision) return 0;
                NSString *input = [[NSString alloc] initWithBytes:text length:textLen
                                                        encoding:NSUTF8StringEncoding];
                if (input && [model getVector:output forString:input]) return model.dimension;
            }
        } @catch (NSException *exception) {
            // Keep native exceptions and their potentially sensitive text local.
            return 0;
        }
        return 0;
    }
}
