import type { MindMemory } from './store.ts';
import type { ApprovedKnowledge, LearningKind } from './learning.ts';

export function mindMemoryToApprovedKnowledge(memory: MindMemory): ApprovedKnowledge {
  const kind: LearningKind = memory.category === 'instruction' ? 'instruction' : 'observation';
  return {
    recordId: memory.id,
    title: memory.title,
    content: memory.content,
    sourceName: memory.sourceName,
    sourceSha256: memory.sourceSha256,
    confidence: memory.confidence,
    version: memory.version,
    kind,
    category: memory.category,
  };
}

export function memoryContextForProvider<T extends { kind?: string }>(
  knowledge: T[],
  providerKind: 'cloud' | 'local' | 'deterministic',
  allowCloudMemoryContext: boolean,
): T[] {
  return providerKind === 'cloud' && !allowCloudMemoryContext ? [] : knowledge;
}
